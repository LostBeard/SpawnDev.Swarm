using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;
using SpawnDev.UnitTesting;
using Uint8Array = SpawnDev.SpawnJS.JSObjects.Uint8Array;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>Messages whose payload stays in JavaScript when a member runs in a browser (Worf, 2026-12-24), over REAL RTC.</summary>
    public abstract partial class SwarmTestBase
    {
        private static byte[] RandomBytes(int length, int seed)
        {
            var bytes = new byte[length];
            new Random(seed).NextBytes(bytes);
            return bytes;
        }

        private static void InJSNeedsABrowser()
        {
            if (!OperatingSystem.IsBrowser()) throw new UnsupportedTestException("payloads in JavaScript need a browser (desktop lane: Session_PayloadInJS_StaysThere checks the refusal)");
        }

        /// <summary>
        /// A small message and a 1 MiB view into a larger buffer arrive intact, and only the heads of the frames pass through .NET's memory.
        /// The payloads are read after both handlers have returned: they are the handler's to keep. On desktop the call refuses.
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_PayloadInJS_StaysThere()
        {
            using var p = await ConnectSessionsAsync();
            if (!OperatingSystem.IsBrowser())
            {
                try { p.B.RegisterInJS(0x164, SwarmRole.Worker, _ => Task.CompletedTask); }
                catch (PlatformNotSupportedException) { return; }
                throw new Exception("RegisterInJS did not refuse on desktop");
            }
            var got = new List<SwarmJSMessage>();
            var two = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            p.B.RegisterInJS(0x164, SwarmRole.Worker, m => { got.Add(m); if (got.Count == 2) two.TrySetResult(); return Task.CompletedTask; });
            var twice = false;
            try { p.B.Register(0x164, SwarmRole.Worker, _ => Task.CompletedTask); twice = true; } catch (InvalidOperationException) { }
            Expect(!twice, "one type was registered both ways");
            p.A.Start(); p.B.Start();

            var small = new byte[] { 1, 2, 3 };
            var large = RandomBytes(1024 * 1024, 42);
            using var smallJS = new Uint8Array(small);
            using var around = new Uint8Array(large.Length + 300);
            around.Set(large, 100);
            using var view = around.SubArray(100, 100 + large.Length);

            var before = Interlocked.Read(ref WireFrame.BytesCopied);
            await p.A.SendAsync(0x164, smallJS, SwarmChannelKind.Control);
            await p.A.SendAsync(0x164, view, SwarmChannelKind.Bulk);
            await Within(two.Task.ContinueWith(_ => 0), 30000, "both messages");
            var copied = Interlocked.Read(ref WireFrame.BytesCopied) - before;

            var ctl = got.Single(m => m.Channel == SwarmChannelKind.Control);
            var bulk = got.Single(m => m.Channel == SwarmChannelKind.Bulk);
            using (ctl.Payload) using (bulk.Payload)
            {
                Expect(ctl.Payload.ReadBytes().AsSpan().SequenceEqual(small), "small payload differs");
                Expect(bulk.Payload.ReadBytes().AsSpan().SequenceEqual(large), $"1 MiB payload differs ({bulk.Payload.Length} bytes received)");
                Expect(ctl.Type == 0x164 && bulk.Type == 0x164 && ctl.MsgId.Length == 16 && bulk.MsgId.Length == 16, "wrong type or MsgId");
            }
            Expect(around.Length == large.Length + 300 && view.ReadBytes().AsSpan().SequenceEqual(large), "the sender's array was changed");
            Expect(copied < 32 * 1024, $"{copied} bytes went through .NET's memory for a payload of {large.Length}");
            Expect(!p.B.Closed.IsCompleted, $"session closed: {(p.B.Closed.IsCompleted ? p.B.Closed.Result : SwarmCloseReason.Open)}");
        }

        /// <summary>Either side can use either way: the frames are the same, at every size where the number of fragments changes.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_PayloadInJS_MixesWithBytes()
        {
            InJSNeedsABrowser();
            using var p = await ConnectSessionsAsync();
            const int chunk = SwarmSession.MaxFragmentBytes - 128;
            int[] sizes = { 0, 1, SwarmSession.MaxFragmentBytes - 64, SwarmSession.MaxFragmentBytes - 63, chunk * 2, chunk * 2 + 1, 200_000 };
            var atB = new List<byte[]>();
            var atA = new List<byte[]>();
            var all = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            void Count() { if (atA.Count == sizes.Length && atB.Count == sizes.Length) all.TrySetResult(); }
            p.B.RegisterInJS(0x164, SwarmRole.Worker, m => { using (m.Payload) atB.Add(m.Payload.ReadBytes()); Count(); return Task.CompletedTask; });
            p.A.Register(0x165, SwarmRole.Worker, m => { atA.Add(m.Payload); Count(); return Task.CompletedTask; });
            p.A.Start(); p.B.Start();
            for (int i = 0; i < sizes.Length; i++)
            {
                var bytes = RandomBytes(sizes[i], i);
                using var inJS = new Uint8Array(bytes);
                await p.A.SendAsync(0x164, bytes, SwarmChannelKind.Bulk);   // bytes, received in JavaScript
                await p.B.SendAsync(0x165, inJS, SwarmChannelKind.Bulk);    // JavaScript, received as bytes
            }
            await Within(all.Task.ContinueWith(_ => 0), 30000, $"all messages (A {atA.Count}, B {atB.Count} of {sizes.Length})");
            for (int i = 0; i < sizes.Length; i++)
            {
                var bytes = RandomBytes(sizes[i], i);
                Expect(atB[i].AsSpan().SequenceEqual(bytes), $"{sizes[i]} bytes received in JavaScript differ ({atB[i].Length})");
                Expect(atA[i].AsSpan().SequenceEqual(bytes), $"{sizes[i]} bytes sent from JavaScript differ ({atA[i].Length})");
            }
        }

        /// <summary>A payload that stays in JavaScript is let in as strictly as any other: bad frames, a replay and a missing role close the session, and the handler never runs.</summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Session_PayloadInJS_BadFramesClose()
        {
            InJSNeedsABrowser();
            const ushort type = 0x164, fragment = 1;
            CanonicalWriter Head(ushort t, ulong seq) => new CanonicalWriter().U16(t).Bytes(new byte[16]).U64(seq);
            async Task Check(string what, SwarmCloseReason expected, int runs, SwarmRole needed, params byte[][] frames)
            {
                using var p = await ConnectSessionsAsync(roleA: SwarmRole.Worker);
                var handled = 0;
                p.B.RegisterInJS(type, needed, m => { m.Payload.Dispose(); handled++; return Task.CompletedTask; });
                p.A.Start(); p.B.Start();
                foreach (var frame in frames) p.CtlA.DataChannel.Send(frame);
                var reason = await Within(p.B.Closed, 10000, $"B to close ({what})");
                Expect(reason == expected, $"{what}: expected {expected}, got {reason}");
                Expect(handled == runs, $"{what}: the handler ran {handled} times, expected {runs}");
            }
            byte[] Fragment(ulong seq, uint index, uint count, uint length, byte[] part) =>
                Head(fragment, seq).Bytes([.. new CanonicalWriter().U16(type).U32(index).U32(count).U32(length).ToArray(), .. part]).ToArray();

            await Check("payload shorter than it says", SwarmCloseReason.Malformed, 0, SwarmRole.Worker, [.. Head(type, 1).U32(5).ToArray(), 1, 2]);
            await Check("bytes behind the payload", SwarmCloseReason.Malformed, 0, SwarmRole.Worker, [.. Head(type, 1).U32(1).ToArray(), 1, 2]);
            await Check("part shorter than it says", SwarmCloseReason.Malformed, 0, SwarmRole.Worker, Fragment(1, 0, 2, 5, [1, 2]));
            await Check("second part first", SwarmCloseReason.Malformed, 0, SwarmRole.Worker, Fragment(1, 1, 2, 2, [1, 2]));
            await Check("the first part twice", SwarmCloseReason.Malformed, 0, SwarmRole.Worker, Fragment(1, 0, 2, 2, [1, 2]), Fragment(2, 0, 2, 2, [1, 2]));
            await Check("replay", SwarmCloseReason.SeqViolation, 1, SwarmRole.Worker, Head(type, 1).Bytes([1]).ToArray(), Head(type, 1).Bytes([2]).ToArray());
            await Check("role", SwarmCloseReason.Unauthorized, 0, SwarmRole.Coordinator, Head(type, 1).Bytes([1]).ToArray());
        }
    }
}
