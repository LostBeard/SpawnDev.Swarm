using SpawnDev.RTC;
using SpawnDev.RTC.Signaling;
using SpawnDev.Swarm.Handshake;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>
    /// What the connector does with connections that come to nothing (0.3.20). The tests carry offers and answers themselves, so that the order is the one
    /// under test and not a matter of luck.
    /// </summary>
    public abstract partial class SwarmTestBase
    {
        private static string Bare(string sdp) => string.Join("\n", sdp.Split('\n').Where(l => !l.StartsWith("a=candidate:")));

        private async Task<(PushPair Pair, List<string> Failures)> UnannouncedPairAsync(TimeSpan timeout)
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            var p = MakePair(a, await PairedVerifierAsync(s, reg), b, await PairedVerifierAsync(s, reg), timeout: timeout);
            var failures = new List<string>();
            p.A.OnHandshakeFailed += r => { lock (failures) failures.Add($"A: {r.Failure}, {r.Detail}"); };
            p.B.OnHandshakeFailed += r => { lock (failures) failures.Add($"B: {r.Failure}, {r.Detail}"); };
            return (p, failures);
        }

        /// <summary>
        /// Both devices offer, and A has the answer to its own offer while it still works on the one from B, which wins. A gave the channels of B's connection to
        /// its own, which it had just given up: no handshake, 15 s of silence, and the two met again only with the next announce.
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Connector_CrossingOffers_TheWinnerGetsItsSession()
        {
            var (p, failures) = await UnannouncedPairAsync(TimeSpan.FromSeconds(8));
            await using var _ = p;
            RtcPeerConnectionRoomHandler a = p.A.Prepare(), b = p.B.Prepare();
            byte[] idA = Enumerable.Repeat((byte)1, 20).ToArray(), idB = Enumerable.Repeat((byte)2, 20).ToArray();
            // The lower offer id wins: A's highest against B's lowest of five.
            var fromA = (await a.CreateOffersAsync(5, default)).OrderBy(o => Convert.ToHexString(o.OfferId), StringComparer.Ordinal).Last();
            var fromB = (await b.CreateOffersAsync(5, default)).OrderBy(o => Convert.ToHexString(o.OfferId), StringComparer.Ordinal).First();
            if (string.CompareOrdinal(Convert.ToHexString(fromB.OfferId), Convert.ToHexString(fromA.OfferId)) >= 0) throw new UnsupportedTestException("the ids fell the other way round (1 in 252)");

            var held = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var go = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var create = a.OnPeerConnectionCreated!;
            a.OnPeerConnectionCreated = async (pc, remote) => { await create(pc, remote); if (remote.Length > 0) { held.TrySetResult(); await go.Task; } };
            var late = a.HandleOfferAsync(idB, fromB.OfferId, fromB.OfferSdp, default);
            await held.Task;
            // Without addresses: A's own offer must not connect the two before the other one is through.
            var answerOfB = await b.HandleOfferAsync(idA, fromA.OfferId, Bare(fromA.OfferSdp), default) ?? throw new Exception("fixture: B gave no answer");
            await a.HandleAnswerAsync(idB, fromA.OfferId, Bare(answerOfB), default);
            go.SetResult();
            var answerOfA = await late ?? throw new Exception("fixture: A refused the offer that wins");
            await b.HandleAnswerAsync(idA, fromB.OfferId, answerOfA, default);

            await WaitForAsync(() => { lock (p.SA) lock (p.SB) return p.SA.Count == 1 && p.SB.Count == 1; }, 20000, "a session on both sides");
            await Task.Delay(9000); // past the timeout of the connections that were given up
            lock (failures) Expect(failures.Count == 0, "a connection that gave way was reported as a failure: " + string.Join("; ", failures));
            Expect(!Only(p.SA).Closed.IsCompleted && !Only(p.SB).Closed.IsCompleted, "the session did not last");
        }

        /// <summary>The device that answers an offer hears of it when no connection comes of it. Only the one that made the offer did.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Connector_NothingConnects_BothSidesAreTold()
        {
            var (p, failures) = await UnannouncedPairAsync(TimeSpan.FromSeconds(3));
            await using var _ = p;
            RtcPeerConnectionRoomHandler a = p.A.Prepare(), b = p.B.Prepare();
            byte[] idA = Enumerable.Repeat((byte)1, 20).ToArray(), idB = Enumerable.Repeat((byte)2, 20).ToArray();
            var offer = (await a.CreateOffersAsync(1, default))[0];
            var answer = await b.HandleOfferAsync(idA, offer.OfferId, Bare(offer.OfferSdp), default) ?? throw new Exception("fixture: no answer");
            await a.HandleAnswerAsync(idB, offer.OfferId, Bare(answer), default);
            await WaitForAsync(() => { lock (failures) return failures.Count == 2; }, 15000, "both sides to be told");
            lock (failures) Expect(failures.Any(f => f.StartsWith("A: Timeout")) && failures.Any(f => f.StartsWith("B: Timeout")), string.Join("; ", failures));
            Expect(p.A.Tracked == 0 && p.B.Tracked == 0, $"still kept: {p.A.Tracked} on A, {p.B.Tracked} on B");
        }

        /// <summary>Offers that nobody answers, and sessions that have ended, leave nothing behind in the connector.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Connector_WhatEnded_IsForgotten()
        {
            var (p, failures) = await UnannouncedPairAsync(TimeSpan.FromSeconds(15));
            await using var _ = p;
            RtcPeerConnectionRoomHandler a = p.A.Prepare(), b = p.B.Prepare();
            a.OfferLifetime = TimeSpan.FromSeconds(3);
            byte[] idA = Enumerable.Repeat((byte)1, 20).ToArray(), idB = Enumerable.Repeat((byte)2, 20).ToArray();
            var offers = await a.CreateOffersAsync(5, default);
            Expect(p.A.Tracked == 5, $"fixture: {p.A.Tracked} kept after 5 offers");
            var answer = await b.HandleOfferAsync(idA, offers[4].OfferId, offers[4].OfferSdp, default) ?? throw new Exception("fixture: no answer");
            await a.HandleAnswerAsync(idB, offers[4].OfferId, answer, default);
            await WaitForAsync(() => { lock (p.SA) lock (p.SB) return p.SA.Count == 1 && p.SB.Count == 1; }, 20000, "a session on both sides");
            await WaitForAsync(() => p.A.Tracked == 1, 15000, "the four offers nobody answered to be forgotten");
            Expect(!Only(p.SA).Closed.IsCompleted, "the session went with them");
            Only(p.SA).Close();
            await WaitForAsync(() => p.A.Tracked == 0 && p.B.Tracked == 0, 15000, "the ended session to be forgotten on both sides");
            lock (failures) Expect(failures.Count == 0, string.Join("; ", failures));
        }
    }
}
