using System.Security.Cryptography;
using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Handshake;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Pairing;
using SpawnDev.Swarm.Registry;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>QR pairing (single-use token bound to the connection, commit-before-reveal, 6-digit code) over REAL RTC.</summary>
    public abstract partial class SwarmTestBase
    {
        private sealed record OwnerSide(Swarm Swarm, PairingHost Host, RegistryVerifier Verifier);

        private async Task<OwnerSide> NewOwnerAsync()
        {
            var s = await NewSwarmAsync();
            var reg = await SwarmRegistry.CreateSignedAsync(s.Root, s.HiveId, 1,
                new[] { new SwarmMember(s.Root.PublicKey, SwarmRole.Owner, 100, "owner device", 1) },
                new[] { new SwarmOwner(s.Root.PublicKey, "root", 1) }, Array.Empty<SwarmRevocation>());
            var v = await PairedVerifierAsync(s, reg);
            return new OwnerSide(s, new PairingHost(Crypto, s.Root, v), v);
        }

        /// <summary>The owner confirms because the code it shows equals the one the new device shows; the device is enrolled on both sides.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Pairing_CodesMatch_DeviceEnrolled()
        {
            var o = await NewOwnerAsync();
            var invite = PairingInvite.FromBytes(o.Host.CreateInvite(TimeSpan.FromMinutes(5)).ToBytes());   // through the QR form
            var phone = await SwarmKey.GenerateAsync(Crypto);
            var guestCode = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var link = await ConnectAsync();
            var host = o.Host.AcceptAsync(link.A, async p => p.ShortCode == await guestCode.Task && p.Label == "phone");
            var guest = PairingGuest.JoinAsync(Crypto, invite, phone, "phone", link.B, c => guestCode.TrySetResult(c));
            var (hr, (gr, gv)) = (await host, await guest);
            Expect(hr.Succeeded, $"host: {hr.Outcome} ({hr.Detail})");
            Expect(gr.Succeeded, $"guest: {gr.Outcome} ({gr.Detail})");
            Expect(hr.ShortCode == gr.ShortCode && hr.ShortCode!.Length == 6, $"codes differ or are not 6 digits: host {hr.ShortCode}, guest {gr.ShortCode}");
            Expect(gv!.Current!.HasRole(phone.PublicKey, SwarmRole.Worker), "the new device's registry does not list it");
            Expect(gv.PinnedRoot.AsSpan().SequenceEqual(o.Swarm.Root.PublicKey), "the new device pinned the wrong root");
            Expect(o.Verifier.Current!.Seq == 2 && o.Verifier.Current.HasRole(phone.PublicKey, SwarmRole.Worker), "the owner's registry was not updated");
        }

        /// <summary>
        /// The invite's role and co-owner flag, chosen by the owner (PLAN-Swarm 2e, Lore): the device enrolls as a Coordinator and is
        /// listed in the registry's owners, so after a takeover the hive still has someone to hold the lease. A plain invite still
        /// enrolls a Worker that is not an owner.
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Pairing_InviteRoleAndCoOwner_Applied()
        {
            var o = await NewOwnerAsync();
            async Task<(PairingResult Host, RegistryVerifier? Guest, SwarmKey Device)> PairAsync(PairingInvite invite, string label)
            {
                var device = await SwarmKey.GenerateAsync(Crypto);
                var code = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
                using var link = await ConnectAsync();
                var host = o.Host.AcceptAsync(link.A, async p => p.ShortCode == await code.Task);
                var guest = PairingGuest.JoinAsync(Crypto, invite, device, label, link.B, c => code.TrySetResult(c));
                var (hr, (gr, gv)) = (await host, await guest);
                Expect(hr.Succeeded && gr.Succeeded, $"pairing {label}: host {hr.Outcome} ({hr.Detail}), guest {gr.Outcome} ({gr.Detail})");
                return (hr, gv, device);
            }
            var (_, _, desktop) = await PairAsync(o.Host.CreateInvite(TimeSpan.FromMinutes(5), role: SwarmRole.Coordinator, coOwner: true), "desktop");
            var reg = o.Verifier.Current!;
            Expect(reg.Members.Single(m => m.DevicePublicKey.AsSpan().SequenceEqual(desktop.PublicKey)).Role == SwarmRole.Coordinator, "the device was not enrolled as a Coordinator");
            Expect(reg.IsActiveOwner(desktop.PublicKey), "the device was not listed as a co-owner");
            var (_, _, phone) = await PairAsync(o.Host.CreateInvite(TimeSpan.FromMinutes(5)), "phone");
            reg = o.Verifier.Current!;
            Expect(reg.Members.Single(m => m.DevicePublicKey.AsSpan().SequenceEqual(phone.PublicKey)).Role == SwarmRole.Worker && !reg.IsActiveOwner(phone.PublicKey), "a plain invite did not enroll a Worker that is not an owner");
            Expect(reg.IsActiveOwner(desktop.PublicKey), "a later pairing dropped the co-owner");
        }

        /// <summary>The owner declines: nothing is enrolled and the owner's registry is unchanged.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Pairing_OwnerDeclines_NothingEnrolled()
        {
            var o = await NewOwnerAsync();
            var invite = o.Host.CreateInvite(TimeSpan.FromMinutes(5));
            var phone = await SwarmKey.GenerateAsync(Crypto);
            using var link = await ConnectAsync();
            var host = o.Host.AcceptAsync(link.A, _ => Task.FromResult(false));
            var guest = PairingGuest.JoinAsync(Crypto, invite, phone, "phone", link.B);
            var (hr, (gr, gv)) = (await host, await guest);
            Expect(hr.Outcome == PairingOutcome.Declined, $"host: expected Declined, got {hr.Outcome}");
            Expect(!gr.Succeeded && gv == null, $"guest enrolled despite the decline: {gr.Outcome}");
            Expect(o.Verifier.Current!.Seq == 1, $"the owner's registry moved to seq {o.Verifier.Current.Seq}");
        }

        /// <summary>A token is consumed by the first attempt even when that attempt fails; a second attempt with the same invite is refused.</summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Pairing_TokenSingleUse()
        {
            var o = await NewOwnerAsync();
            var invite = o.Host.CreateInvite(TimeSpan.FromMinutes(5));
            var phone = await SwarmKey.GenerateAsync(Crypto);
            using (var first = await ConnectAsync())
            {
                var h1 = o.Host.AcceptAsync(first.A, _ => Task.FromResult(false));
                await PairingGuest.JoinAsync(Crypto, invite, phone, "phone", first.B);
                Expect((await h1).Outcome == PairingOutcome.Declined, "test setup: first attempt was not declined");
            }
            using var second = await ConnectAsync();
            var h2 = o.Host.AcceptAsync(second.A, _ => Task.FromResult(true));
            var (gr, _) = await PairingGuest.JoinAsync(Crypto, invite, phone, "phone", second.B);
            var hr = await h2;
            Expect(hr.Outcome == PairingOutcome.TokenUsed, $"host: expected TokenUsed, got {hr.Outcome} ({hr.Detail})");
            Expect(!gr.Succeeded, "the guest enrolled with a used token");
        }

        /// <summary>An expired invite is refused.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Pairing_ExpiredToken_Refused()
        {
            var o = await NewOwnerAsync();
            var invite = o.Host.CreateInvite(TimeSpan.FromSeconds(-1));
            var phone = await SwarmKey.GenerateAsync(Crypto);
            using var link = await ConnectAsync();
            var host = o.Host.AcceptAsync(link.A, _ => Task.FromResult(true));
            var (gr, _) = await PairingGuest.JoinAsync(Crypto, invite, phone, "phone", link.B);
            var hr = await host;
            Expect(hr.Outcome == PairingOutcome.TokenExpired, $"host: expected TokenExpired, got {hr.Outcome}");
            Expect(!gr.Succeeded, "the guest enrolled with an expired token");
        }

        /// <summary>A device that does not hold the invite's token (right hive and root, made-up token) is refused.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Pairing_WithoutToken_Refused()
        {
            var o = await NewOwnerAsync();
            var real = o.Host.CreateInvite(TimeSpan.FromMinutes(5));
            var forged = real with { Token = RandomNumberGenerator.GetBytes(32) };
            var phone = await SwarmKey.GenerateAsync(Crypto);
            using var link = await ConnectAsync();
            var host = o.Host.AcceptAsync(link.A, _ => Task.FromResult(true));
            var (gr, _) = await PairingGuest.JoinAsync(Crypto, forged, phone, "phone", link.B);
            var hr = await host;
            Expect(hr.Outcome == PairingOutcome.BadTokenProof, $"host: expected BadTokenProof, got {hr.Outcome} ({hr.Detail})");
            Expect(!gr.Succeeded, "the guest enrolled without the token");
        }

        /// <summary>
        /// Commit-before-reveal: a device that reveals a different nonce than the one it committed to (what an attacker grinding
        /// the code would have to do after seeing the owner's nonce) is refused, and the token is burned.
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Pairing_RevealMismatch_Refused()
        {
            var o = await NewOwnerAsync();
            var invite = o.Host.CreateInvite(TimeSpan.FromMinutes(5));
            var phone = await SwarmKey.GenerateAsync(Crypto);
            using var link = await ConnectAsync();
            var host = o.Host.AcceptAsync(link.A, _ => Task.FromResult(true));
            // Hand-driven guest: commits to one nonce, reveals another.
            var fps = await link.B.GetVerifiedFingerprintsAsync() ?? throw new Exception("no fingerprints");
            var committed = RandomNumberGenerator.GetBytes(32);
            var commit = await PairingMath.CommitAsync(Crypto, committed, fps.Local, phone.PublicKey);
            var proof = PairingMath.TokenProof(invite.Token, phone.PublicKey, "phone", fps.Local, fps.Remote);
            link.B.Send(Frame(PairingTags.FrameEnrollRequest, new CanonicalWriter().Tag(PairingTags.EnrollRequest)
                .Bytes(phone.PublicKey).String("phone").Bytes(SHA256.HashData(invite.Token)).Bytes(proof).Bytes(commit).ToArray()));
            using var cts = new CancellationTokenSource(20000);
            var nonceFrame = await link.B.ReceiveAsync(cts.Token);
            Expect(nonceFrame[0] == PairingTags.FramePairNonce, $"expected PairNonce, got frame {nonceFrame[0]}");
            link.B.Send(Frame(PairingTags.FrameReveal, RandomNumberGenerator.GetBytes(32)));   // not the committed nonce
            var hr = await host;
            Expect(hr.Outcome == PairingOutcome.CommitMismatch, $"host: expected CommitMismatch, got {hr.Outcome} ({hr.Detail})");

            using var retry = await ConnectAsync();
            var h2 = o.Host.AcceptAsync(retry.A, _ => Task.FromResult(true));
            await PairingGuest.JoinAsync(Crypto, invite, phone, "phone", retry.B);
            Expect((await h2).Outcome == PairingOutcome.TokenUsed, "the token was not burned by the failed attempt");
        }

        /// <summary>
        /// A relay that terminates DTLS on both sides and forwards every frame, even holding the real invite: the token proof
        /// binds both DTLS fingerprints, so the owner refuses it before any code is shown.
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Pairing_RelayMitm_Refused()
        {
            var o = await NewOwnerAsync();
            var invite = o.Host.CreateInvite(TimeSpan.FromMinutes(5));
            var phone = await SwarmKey.GenerateAsync(Crypto);
            using var toHost = await ConnectAsync();   // host <-> relay
            using var toGuest = await ConnectAsync();  // relay <-> guest
            using var stop = new CancellationTokenSource();
            async Task Pump(ISwarmControlChannel from, ISwarmControlChannel to) { try { while (true) to.Send(await from.ReceiveAsync(stop.Token)); } catch { } }
            var p1 = Pump(toHost.B, toGuest.A);
            var p2 = Pump(toGuest.A, toHost.B);
            var asked = false;
            var host = o.Host.AcceptAsync(toHost.A, _ => { asked = true; return Task.FromResult(true); });
            var (gr, _) = await PairingGuest.JoinAsync(Crypto, invite, phone, "phone", toGuest.B, timeout: TimeSpan.FromSeconds(20));
            var hr = await host;
            stop.Cancel();
            await Task.WhenAll(p1, p2);
            Expect(hr.Outcome == PairingOutcome.BadTokenProof, $"host: expected BadTokenProof, got {hr.Outcome} ({hr.Detail})");
            Expect(!asked, "the owner was asked to confirm a relayed pairing");
            Expect(!gr.Succeeded, "the guest enrolled through a relay");
        }

        private static byte[] Frame(byte type, byte[] body)
        {
            var f = new byte[body.Length + 1];
            f[0] = type;
            body.CopyTo(f, 1);
            return f;
        }
    }
}
