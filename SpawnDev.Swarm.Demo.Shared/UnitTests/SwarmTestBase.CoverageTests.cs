using System.Reflection;
using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>PLAN-Swarm tests 7 (authorization table), 12 (chunk reassembly), 19 (per-channel Seq under load), 22 (non-extractable key).</summary>
    public abstract partial class SwarmTestBase
    {
        private static readonly SwarmRole[] AllRoles = { SwarmRole.Worker, SwarmRole.Coordinator, SwarmRole.Admin, SwarmRole.Owner };

        /// <summary>
        /// Test 7. Every service-type constant in <see cref="SwarmServiceTypes"/> has a row in its table (so adding a type without
        /// one fails here), and every service type is sent from a peer of every role: delivered when the role meets the row,
        /// otherwise the session closes Unauthorized without calling the handler. An unregistered service type closes UnknownType.
        /// </summary>
        [TestMethod(Timeout = 240_000)]
        public async Task Authorization_Table_EveryTypeFromEveryRole()
        {
            var constants = typeof(SwarmServiceTypes).GetFields(BindingFlags.Public | BindingFlags.Static)
                .Where(f => f.IsLiteral && f.FieldType == typeof(ushort)).Select(f => (f.Name, Type: (ushort)f.GetRawConstantValue()!)).ToList();
            Expect(constants.Count > 0, "no service-type constants found");
            foreach (var (name, type) in constants)
            {
                Expect(SwarmServiceTypes.MinimumRole.ContainsKey(type), $"service type {name} ({type}) has no row in SwarmServiceTypes.MinimumRole");
                Expect(type >= 16 && type < SwarmSession.FirstApplicationType, $"service type {name} ({type}) is outside 16-255");
            }
            Expect(SwarmServiceTypes.MinimumRole.Count == constants.Count, "the table has a row for a type with no constant");

            // The expected roles are written HERE, not read from the table under test: a test that took them from
            // SwarmServiceTypes passed with the lease row opened to Workers (red check, 2026-11-29). A new service type fails
            // this until its row is added here too, which is the point: every new type gets a reviewed role.
            var expected = new Dictionary<ushort, SwarmRole>
            {
                [SwarmServiceTypes.Lease] = SwarmRole.Coordinator,
                [SwarmServiceTypes.Relay] = SwarmRole.Worker,          // forwarding; the ORIGIN is checked per inner type
                [SwarmServiceTypes.RegistrySync] = SwarmRole.Worker,   // pushes are verified like any registry
            };
            foreach (var (name, type) in constants)
                Expect(expected.TryGetValue(type, out var want) && SwarmServiceTypes.MinimumRole[type] == want,
                    $"service type {name} ({type}): table says {SwarmServiceTypes.MinimumRole[type]}, the reviewed role is {(expected.TryGetValue(type, out var w) ? w.ToString() : "missing from this test")}");

            foreach (var (name, type) in constants)
            {
                var min = expected[type];
                foreach (var role in AllRoles)
                {
                    using var p = await ConnectSessionsAsync(roleA: role, roleB: SwarmRole.Worker);
                    var handled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    p.B.RegisterService(type, _ => { handled.TrySetResult(); return Task.CompletedTask; });
                    p.A.Start(); p.B.Start();
                    await p.A.SendServiceAsync(type, new byte[] { 1 }, SwarmChannelKind.Control);
                    if (role >= min)
                    {
                        await Within(handled.Task.ContinueWith(_ => 0), 10000, $"{name} from {role} to be delivered");
                        Expect(!p.B.Closed.IsCompleted, $"{name} from {role}: delivered but the session closed ({(p.B.Closed.IsCompleted ? p.B.Closed.Result : default)})");
                    }
                    else
                    {
                        var reason = await Within(p.B.Closed, 10000, $"{name} from {role} to close the session");
                        Expect(reason == SwarmCloseReason.Unauthorized, $"{name} from {role}: expected Unauthorized, got {reason}");
                        Expect(!handled.Task.IsCompleted, $"{name} from {role}: the handler ran for an unauthorized sender");
                    }
                }
            }

            // A service type with no handler on the receiver (and no row) closes UnknownType.
            using (var q = await ConnectSessionsAsync(roleA: SwarmRole.Owner))
            {
                q.A.Start(); q.B.Start();
                await q.A.SendServiceAsync(255, new byte[] { 1 }, SwarmChannelKind.Control);
                var reason = await Within(q.B.Closed, 10000, "an unregistered service type to close the session");
                Expect(reason == SwarmCloseReason.UnknownType, $"unregistered service type: expected UnknownType, got {reason}");
            }
        }

        /// <summary>
        /// Test 12. Hand-built fragment streams on swarm-bulk, each on a fresh session: a chunk out of order, a total that changes
        /// mid-message (the P2P ReceiveChunk bug), a duplicate chunk, and an oversized total all close the session Malformed, and
        /// no partial message reaches the handler.
        /// </summary>
        [TestMethod(Timeout = 180_000)]
        public async Task Fragments_Malformed_CloseSession()
        {
            byte[] Frag(byte[] msgId, ulong seq, uint index, uint count, int bytes = 1000) =>
                new CanonicalWriter().U16(1).Bytes(msgId).U64(seq)
                    .Bytes(new CanonicalWriter().U16(0x164).U32(index).U32(count).Bytes(new byte[bytes]).ToArray()).ToArray();
            var cases = new (string Name, Func<byte[], byte[][]> Frames)[]
            {
                ("out of order", id => new[] { Frag(id, 1, 1, 3) }),
                ("total changes", id => new[] { Frag(id, 1, 0, 3), Frag(id, 2, 1, 5) }),
                ("duplicate chunk", id => new[] { Frag(id, 1, 0, 3), Frag(id, 2, 0, 3) }),
                ("oversized total", id => new[] { Frag(id, 1, 0, uint.MaxValue) }),
            };
            foreach (var (name, frames) in cases)
            {
                using var p = await ConnectSessionsAsync();
                var handled = false;
                p.B.Register(0x164, SwarmRole.Worker, _ => { handled = true; return Task.CompletedTask; });
                p.A.Start(); p.B.Start();
                var id = new byte[16]; new Random(name.Length).NextBytes(id);
                foreach (var f in frames(id)) p.BulkA.DataChannel.Send(f);
                var reason = await Within(p.B.Closed, 10000, $"{name}: B to close");
                Expect(reason == SwarmCloseReason.Malformed, $"{name}: expected Malformed, got {reason} ({p.B.CloseDetail})");
                Expect(!handled, $"{name}: a partial message reached the handler");
            }
        }

        /// <summary>An open session tells how its data travels. Both ends are on this machine here, so the route is direct.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_SelectedRoute_IsReadable()
        {
            using var p = await ConnectSessionsAsync();
            p.A.Start(); p.B.Start();
            foreach (var (who, session) in new[] { ("A", p.A), ("B", p.B) })
            {
                var route = await session.GetSelectedRouteAsync() ?? throw new Exception($"{who}: an open session has no selected route");
                if (route.IsRelayed) throw new Exception($"{who}: a same-machine session reads as relayed: {route}");
                if (string.IsNullOrEmpty(route.LocalType) || string.IsNullOrEmpty(route.RemoteType)) throw new Exception($"{who}: candidate types missing: {route}");
            }
        }

        /// <summary>
        /// Test 19. Both channels busy at once (a stream of control messages and a stream of large fragmented bulk messages, sent
        /// concurrently, with a bulk handler that yields): every message arrives once, in order per channel, and the session
        /// stays open. Seq is counted per channel because SCTP does not order across streams.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Session_PerChannelSeq_BothChannelsBusy()
        {
            using var p = await ConnectSessionsAsync();
            const int ctlCount = 400, bulkCount = 24;
            var ctlGot = new List<int>(); var bulkGot = new List<int>();
            var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            void Check() { lock (ctlGot) lock (bulkGot) if (ctlGot.Count == ctlCount && bulkGot.Count == bulkCount) done.TrySetResult(); }
            p.B.Register(0x164, SwarmRole.Worker, m =>
            {
                var i = BitConverter.ToInt32(m.Payload, 0);
                if (m.Channel == SwarmChannelKind.Control) lock (ctlGot) ctlGot.Add(i); else lock (bulkGot) bulkGot.Add(i);
                Check();
                return m.Channel == SwarmChannelKind.Bulk ? Task.Delay(5) : Task.CompletedTask;
            });
            p.A.Start(); p.B.Start();
            var ctl = Task.Run(async () => { for (int i = 0; i < ctlCount; i++) await p.A.SendAsync(0x164, BitConverter.GetBytes(i), SwarmChannelKind.Control); });
            var bulk = Task.Run(async () =>
            {
                var big = new byte[256 * 1024];
                for (int i = 0; i < bulkCount; i++) { BitConverter.TryWriteBytes(big, i); await p.A.SendAsync(0x164, big, SwarmChannelKind.Bulk); }
            });
            await Within(Task.WhenAll(ctl, bulk).ContinueWith(t => { if (t.IsFaulted) throw t.Exception!; return 0; }), 60000, "both senders");
            await Within(done.Task.ContinueWith(_ => 0), 60000, "every message on both channels");
            Expect(!p.B.Closed.IsCompleted, $"the session closed: {(p.B.Closed.IsCompleted ? p.B.Closed.Result : default)} ({p.B.CloseDetail})");
            Expect(ctlGot.SequenceEqual(Enumerable.Range(0, ctlCount)), "control messages out of order or missing");
            Expect(bulkGot.SequenceEqual(Enumerable.Range(0, bulkCount)), "bulk messages out of order or missing");
        }

        /// <summary>
        /// A peer that stays connected at the transport level but goes silent (no heartbeat, nothing else) is closed
        /// PeerUnresponsive after MissedBeatsBeforeClose missed beats (default 1 s x 6), not after ICE's ~17.5 s (Data, 2026-11-29: request
        /// failover waits on this).
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_SilentPeer_ClosedUnresponsive()
        {
            using var p = await ConnectSessionsAsync();
            p.A.SuppressHeartbeat = true;
            p.A.Start(); p.B.Start();
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var limit = p.B.HeartbeatInterval * p.B.MissedBeatsBeforeClose;
            var reason = await Within(p.B.Closed, (int)(limit.TotalMilliseconds + 12000), "B to give up on the silent peer");
            Expect(reason == SwarmCloseReason.PeerUnresponsive, $"expected PeerUnresponsive, got {reason} ({p.B.CloseDetail})");
            // Closes once silence passes the limit, checked once per beat: between the limit and the limit plus a beat and slack.
            Expect(sw.Elapsed > limit - TimeSpan.FromMilliseconds(500) && sw.Elapsed < limit + p.B.HeartbeatInterval + TimeSpan.FromSeconds(2.5),
                $"closed after {sw.ElapsedMilliseconds} ms; expected just over {limit.TotalMilliseconds:0} ms ({p.B.MissedBeatsBeforeClose} missed beats)");
        }

        /// <summary>A silent peer that the tracker has lost too is closed after two beats of silence, not after six.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_SilentPeer_TrackerLostIt_ClosedSooner()
        {
            using var p = await ConnectSessionsAsync();
            p.A.Start(); p.B.Start();
            await Task.Delay(1500);
            p.A.SuppressHeartbeat = true;
            var sw = System.Diagnostics.Stopwatch.StartNew();
            p.B.PeerMayBeGone();
            var reason = await Within(p.B.Closed, 15000, "B to give up on the silent peer");
            Expect(reason == SwarmCloseReason.PeerUnresponsive, $"expected PeerUnresponsive, got {reason} ({p.B.CloseDetail})");
            Expect(sw.Elapsed >= p.B.HeartbeatInterval * 0.9 && sw.Elapsed < p.B.HeartbeatInterval * 4, $"closed after {sw.ElapsedMilliseconds} ms; expected about 2 beats ({p.B.CloseDetail})");
        }

        /// <summary>A peer that only lost its tracker answers and stays, however often the tracker says that it is gone.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_LivePeer_TrackerLostIt_Stays()
        {
            using var p = await ConnectSessionsAsync();
            p.A.Start(); p.B.Start();
            for (int i = 0; i < 12; i++) { p.A.PeerMayBeGone(); p.B.PeerMayBeGone(); await Task.Delay(500); }
            Expect(!p.A.Closed.IsCompleted && !p.B.Closed.IsCompleted, $"closed a peer that answers: A {p.A.CloseDetail}, B {p.B.CloseDetail}");
        }

        /// <summary>
        /// A peer whose heartbeat TIMER is starved (a background browser tab) but whose network events still run stays open: it
        /// answers each of the other side's heartbeats at once (an echo), so B keeps hearing it. Echoes are never answered, so
        /// B, which hears only echoes, sends none (no ping storm). Bench basis: hidden-tab 1 s timers reach 2.97 s gaps, answers to
        /// the peer's pings 2.07 s (PMT Bench.HiddenTabTimers, 2026-11-30).
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_TimerStarvedPeer_EchoesKeepOpen()
        {
            using var p = await ConnectSessionsAsync();
            p.A.SuppressHeartbeatTimer = true;
            p.A.Start(); p.B.Start();
            await Task.Delay(p.B.HeartbeatInterval * p.B.MissedBeatsBeforeClose * 2); // twice B's silence limit, A sending no beat of its own
            Expect(!p.B.Closed.IsCompleted, $"B closed its timer-starved peer: {(p.B.Closed.IsCompleted ? p.B.Closed.Result : default)} ({p.B.CloseDetail})");
            Expect(p.A.EchoesSent >= p.B.MissedBeatsBeforeClose, $"A echoed {p.A.EchoesSent} of B's heartbeats");
            Expect(p.B.EchoesSent == 0, $"B answered {p.B.EchoesSent} echoes: an echo must never be answered");
        }

        /// <summary>
        /// A peer that floods heartbeats does not decide how often this side transmits: B sends 300 heartbeats as fast as it can,
        /// and A echoes at most one per half heartbeat interval (Data's review: a misbehaving authenticated peer would otherwise
        /// get one echo per beat at line rate, costing a background tab CPU and battery). The session stays open.
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_HeartbeatFlood_EchoesCapped()
        {
            using var p = await ConnectSessionsAsync();
            p.A.Start(); p.B.Start();
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var sent = 0;
            for (int i = 0; i < 300; i++) if (p.B.SendHeartbeatNow()) sent++;
            await Task.Delay(1500);
            var window = sw.Elapsed;
            // B's own timer adds about one beat per second; the cap allows one echo per half interval, plus the first.
            var allowed = (int)(window / (p.A.HeartbeatInterval / 2)) + 2;
            Expect(sent >= 250, $"B sent only {sent} of 300 heartbeats; the flood did not happen");
            Expect(p.A.EchoesSent <= allowed, $"A echoed {p.A.EchoesSent} heartbeats in {window.TotalMilliseconds:0} ms; the cap allows {allowed}");
            Expect(p.A.EchoesSent >= 1, "A never echoed");
            Expect(!p.A.Closed.IsCompleted && !p.B.Closed.IsCompleted, $"the session closed: A {p.A.CloseDetail}, B {p.B.CloseDetail}");
        }

        /// <summary>An idle but healthy pair stays open well past the silence limit: the heartbeats alone keep it alive.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_IdlePair_HeartbeatsKeepOpen()
        {
            using var p = await ConnectSessionsAsync();
            p.A.Start(); p.B.Start();
            await Task.Delay(p.A.HeartbeatInterval * p.A.MissedBeatsBeforeClose * 2); // twice the silence limit, with no application traffic
            Expect(!p.A.Closed.IsCompleted && !p.B.Closed.IsCompleted,
                $"an idle healthy pair closed: A {(p.A.Closed.IsCompleted ? p.A.Closed.Result : default)}, B {(p.B.Closed.IsCompleted ? p.B.Closed.Result : default)}");
        }

        /// <summary>
        /// Signer keys come from peers (lease signers, relay origins), so any 32 bytes can arrive. Keys that are not valid Ed25519
        /// points (y &gt;= p, or a y with no x on the curve) must verify FALSE and never throw, on both platforms. Measured
        /// 2026-11-30 on SpawnJS.Cryptography 2.1.6: neither the browser nor desktop refuses any of these at import (2.1.6 validates
        /// the SPKI encoding, which Swarm always builds correctly from the raw bytes), so this exercises the verify path, where 2.1.6
        /// no longer turns an internal error into "invalid".
        /// </summary>
        [TestMethod]
        public async Task Keys_UnimportablePublicKey_VerifiesFalse()
        {
            // 32-byte values that are not valid Ed25519 public keys on at least some platforms: y >= p (non-canonical), and y values
            // with no matching x on the curve. A peer can put any 32 bytes in a lease signer or a relay origin.
            var candidates = new List<byte[]> { Enumerable.Repeat((byte)0xFF, 32).ToArray() };
            for (byte y = 2; y < 12; y++) { var k = new byte[32]; k[0] = y; candidates.Add(k); }
            var message = new byte[] { 1, 2, 3 };
            var signature = new byte[64];
            var refused = 0;
            foreach (var raw in candidates)
            {
                try { await Identity.SwarmKey.FromPublicKeyAsync(Crypto, raw); }
                catch (System.Security.Cryptography.CryptographicException) { refused++; }
                bool ok;
                try { ok = await Identity.SwarmKey.VerifyAsync(Crypto, raw, message, signature); }
                catch (Exception ex) { throw new Exception($"VerifyAsync threw {ex.GetType().Name} for key {Hex(raw)[..16]}...: {ex.Message}"); }
                Expect(!ok, $"a zero signature verified under key {Hex(raw)[..16]}...");
            }
            _ = refused; // 0 on Chrome 158 and desktop .NET 10 (2026-11-30): the import never fails for 32 well-encoded bytes
        }

        /// <summary>
        /// A device key survives a restart: an extractable key exported with ExportPrivateKeyAsync and restored with
        /// FromPrivateKeyAsync signs as the same identity (both signatures verify under the original public key, and the restored
        /// key's signature verifies under the original key object). A private key paired with someone else's public key is refused.
        /// </summary>
        [TestMethod]
        public async Task Keys_PrivateKey_ExportImportRoundTrip()
        {
            var original = await Identity.SwarmKey.GenerateAsync(Crypto, extractable: true);
            var pkcs8 = await original.ExportPrivateKeyAsync();
            var restored = await Identity.SwarmKey.FromPrivateKeyAsync(Crypto, pkcs8, original.PublicKey);
            Expect(restored.CanSign, "the restored key cannot sign");
            Expect(restored.PublicKey.SequenceEqual(original.PublicKey), "the restored key has a different public key");
            var message = System.Text.Encoding.UTF8.GetBytes("enrol device 7");
            var sig = await restored.SignAsync(message);
            Expect(await original.VerifyAsync(message, sig), "a signature from the restored key does not verify under the original key");
            Expect(await Identity.SwarmKey.VerifyAsync(Crypto, original.PublicKey, message, sig), "a signature from the restored key does not verify under the raw public key");

            var other = await Identity.SwarmKey.GenerateAsync(Crypto, extractable: true);
            Exception? mismatch = null;
            try { await Identity.SwarmKey.FromPrivateKeyAsync(Crypto, await other.ExportPrivateKeyAsync(), original.PublicKey); }
            catch (Exception ex) { mismatch = ex; }
            Expect(mismatch is ArgumentException, $"a private key paired with another device's public key was accepted ({mismatch?.GetType().Name ?? "no exception"})");

            var publicOnly = await Identity.SwarmKey.FromPublicKeyAsync(Crypto, original.PublicKey);
            Exception? noPrivate = null;
            try { await publicOnly.ExportPrivateKeyAsync(); } catch (Exception ex) { noPrivate = ex; }
            Expect(noPrivate is InvalidOperationException, "a public-only key exported a private key");
        }

        /// <summary>
        /// A stored platform key comes back as the same device (PLAN-Swarm 2c, Data): a NON-extractable key handed over through
        /// <c>SwarmKey.Key</c> and wrapped again with FromKeyAsync has the same public key, signs as that device, and is still
        /// non-extractable. A public-only key is refused, because a device key must sign.
        /// </summary>
        [TestMethod]
        public async Task Keys_FromKey_StoredKeyRoundTrip()
        {
            var original = await Identity.SwarmKey.GenerateAsync(Crypto); // non-extractable, as a device key should be
            var restored = await Identity.SwarmKey.FromKeyAsync(Crypto, original.Key);
            Expect(restored.CanSign, "the restored key cannot sign");
            Expect(restored.PublicKey.SequenceEqual(original.PublicKey), "the restored key has a different public key");
            var message = System.Text.Encoding.UTF8.GetBytes("lease renewal 12");
            Expect(await original.VerifyAsync(message, await restored.SignAsync(message)), "the restored key's signature does not verify under the original");
            Exception? export = null;
            try { await restored.ExportPrivateKeyAsync(); } catch (Exception ex) { export = ex; }
            Expect(export != null, "wrapping the stored key made its private key exportable");

            var publicOnly = await Identity.SwarmKey.FromPublicKeyAsync(Crypto, original.PublicKey);
            Exception? refused = null;
            try { await Identity.SwarmKey.FromKeyAsync(Crypto, publicOnly.Key); } catch (Exception ex) { refused = ex; }
            Expect(refused is ArgumentException, $"a public-only key was accepted as a device key ({refused?.GetType().Name ?? "no exception"})");
        }

        /// <summary>
        /// A device keeps one identity across restarts (PLAN-Swarm 2c, on SpawnJS.Cryptography 2.2.0's key store): LoadOrCreateAsync
        /// makes and saves a non-extractable key the first time and returns the SAME key the next time (same public key, signs as
        /// that device, still non-extractable). A public-only key saved under a name loads public-only, and LoadOrCreateAsync
        /// refuses it as a device key. Delete removes both.
        /// </summary>
        [TestMethod]
        public async Task Keys_SaveLoad_LoadOrCreateKeepsTheDevice()
        {
            var tag = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(6));
            var deviceName = "swarm-test-device-" + tag;
            var peerName = "swarm-test-peer-" + tag;
            bool d1 = false, d2 = false;
            try
            {
                var first = await Identity.SwarmKey.LoadOrCreateAsync(Crypto, deviceName);
                Expect(first.CanSign, "the created device key cannot sign");
                var again = await Identity.SwarmKey.LoadOrCreateAsync(Crypto, deviceName);
                Expect(again.PublicKey.SequenceEqual(first.PublicKey), "the second LoadOrCreateAsync returned a different key: the device lost its identity");
                var message = System.Text.Encoding.UTF8.GetBytes("handshake proof");
                Expect(await first.VerifyAsync(message, await again.SignAsync(message)), "the reloaded key's signature does not verify under the first");
                Exception? export = null;
                try { await again.ExportPrivateKeyAsync(); } catch (Exception ex) { export = ex; }
                Expect(export != null, "the reloaded device key's private key is exportable");

                var peer = await Identity.SwarmKey.FromPublicKeyAsync(Crypto, (await Identity.SwarmKey.GenerateAsync(Crypto)).PublicKey);
                await peer.SaveAsync(peerName);
                var pinned = await Identity.SwarmKey.LoadAsync(Crypto, peerName);
                Expect(pinned != null && !pinned.CanSign && pinned.PublicKey.SequenceEqual(peer.PublicKey), "a saved public-only key did not load as the same public-only key");
                Exception? refused = null;
                try { await Identity.SwarmKey.LoadOrCreateAsync(Crypto, peerName); } catch (Exception ex) { refused = ex; }
                Expect(refused is InvalidOperationException, $"LoadOrCreateAsync accepted a public-only key as the device ({refused?.GetType().Name ?? "no exception"})");
            }
            finally
            {
                // Clean up without throwing here, so a failure above is the one reported.
                d1 = await Identity.SwarmKey.DeleteAsync(Crypto, deviceName);
                d2 = await Identity.SwarmKey.DeleteAsync(Crypto, peerName);
            }
            Expect(d1 && d2, $"delete did not remove both keys (device {d1}, peer {d2})");
            Expect(await Identity.SwarmKey.LoadAsync(Crypto, deviceName) == null, "a deleted key still loads");
            Expect(!await Identity.SwarmKey.DeleteAsync(Crypto, deviceName), "deleting a missing key returned true");
        }

        /// <summary>
        /// Test 22. A device key is generated non-extractable (as <see cref="Identity.SwarmKey.GenerateAsync"/> does by default):
        /// exporting its private key must fail. Where the platform cannot enforce that, the test fails with the reason, so the
        /// gap is visible rather than skipped silently.
        /// </summary>
        [TestMethod]
        public async Task Keys_NonExtractable_PrivateKeyCannotBeExported()
        {
            var key = await Crypto.GenerateEd25519Key(false);
            byte[]? exported = null;
            Exception? refused = null;
            try { exported = await Crypto.ExportPrivateKeyPkcs8(key); }
            catch (Exception ex) { refused = ex; }
            Expect(refused != null && exported == null,
                $"{Crypto.GetType().Name}: a non-extractable Ed25519 private key was exported ({exported?.Length ?? 0} bytes PKCS#8)");
        }
    }
}
