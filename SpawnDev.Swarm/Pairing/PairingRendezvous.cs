using System.Security.Cryptography;
using SpawnDev.RTC;
using SpawnDev.RTC.Signaling;
using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Handshake;
using SpawnDev.Swarm.Transport;
using SpawnDev.SpawnJS.Cryptography;

namespace SpawnDev.Swarm.Pairing
{
    /// <summary>
    /// Brings the owner device and a new device together on a tracker for pairing, before the new device is enrolled (so the
    /// hive's own room and handshake cannot be used yet). Both join a room derived from the invite's secret token; the new
    /// device makes the only offer and the owner answers, so they end up on ONE connection with one swarm-ctl channel.
    /// </summary>
    public static class PairingRendezvous
    {
        /// <summary>Domain tag of the pairing room hash.</summary>
        public const string RoomTag = "SpawnDev.Swarm/v1/pair-room";

        /// <summary>The tracker room for an invite: the first 20 bytes of SHA-256 over <see cref="RoomTag"/> and the token.</summary>
        public static async Task<RoomKey> RoomForTokenAsync(IPortableCrypto crypto, byte[] token)
        {
            var hash = await crypto.Digest("SHA-256", new CanonicalWriter().Tag(RoomTag).Bytes(token).ToArray());
            return RoomKey.FromBytes(hash.AsSpan(0, RoomKey.Length));
        }

        /// <summary>A pairing meeting: the open channel (null when nobody came in time) and what to close afterwards.</summary>
        public sealed class Meeting : IAsyncDisposable
        {
            internal TrackerSignalingClient? Client;
            internal RtcPeerConnectionRoomHandler? Handler;
            internal RoomKey Room;
            internal IRTCPeerConnection? Pc;

            /// <summary>The open swarm-ctl channel to the other device, or null when it did not appear in time.</summary>
            public RtcSwarmControlChannel? Channel { get; internal set; }

            /// <summary>
            /// When no channel opened: what happened to each connection the meeting made (connection and ICE state, and on desktop the
            /// candidates and candidate pairs), and whether the tracker gave TURN credentials. Empty when nothing was tried.
            /// </summary>
            public string Diagnostics { get; internal set; } = "";

            /// <inheritdoc/>
            /// <remarks>The connection goes first: the other side waits for that as the sign that its last message was read.</remarks>
            public async ValueTask DisposeAsync()
            {
                try { Pc?.Close(); } catch { }
                if (Client != null)
                {
                    try { await Client.AnnounceAsync(Room, new AnnounceOptions { Event = "stopped" }); } catch { }
                    try { await Client.DisposeAsync(); } catch { }
                }
                try { Handler?.Dispose(); } catch { }
                try { Pc?.Dispose(); } catch { }
            }
        }

        /// <summary>
        /// Joins the invite's room on <paramref name="trackerUrl"/> and waits up to <paramref name="wait"/> for the first swarm-ctl
        /// channel to open. <paramref name="makeOffer"/> is true on the new device only.
        /// </summary>
        public static async Task<Meeting> MeetAsync(IPortableCrypto crypto, string trackerUrl, byte[] token, bool makeOffer, TimeSpan wait,
            RTCPeerConnectionConfig? config = null, Action<System.Net.WebSockets.ClientWebSocketOptions>? configureSocket = null, CancellationToken cancellationToken = default,
            bool useTrackerTurn = false)
        {
            var meeting = new Meeting { Room = await RoomForTokenAsync(crypto, token) };
            var opened = new TaskCompletionSource<RtcSwarmControlChannel>(TaskCreationOptions.RunContinuationsAsynchronously);
            var pcs = new System.Collections.Concurrent.ConcurrentDictionary<string, IRTCPeerConnection>();
            var made = new System.Collections.Concurrent.ConcurrentBag<IRTCPeerConnection>();
            var handler = new RtcPeerConnectionRoomHandler(config) { DataChannelLabel = RtcSwarmControlChannel.Label };
            meeting.Handler = handler;
            handler.OnPeerConnectionCreated = (pc, remoteHex) => { made.Add(pc); if (remoteHex.Length > 0) pcs[remoteHex] = pc; return Task.CompletedTask; };
            handler.OnPeerConnection += (pc, remoteHex) => pcs[remoteHex] = pc;
            handler.OnDataChannel += (dc, remoteHex) =>
            {
                if (dc.Label != RtcSwarmControlChannel.Label || !pcs.TryGetValue(remoteHex, out var pc)) return;
                void Ready()
                {
                    lock (meeting)
                    {
                        if (meeting.Channel != null) return; // the first channel wins; later ones are ignored
                        meeting.Pc = pc;
                        meeting.Channel = new RtcSwarmControlChannel(pc, dc);
                    }
                    opened.TrySetResult(meeting.Channel);
                }
                dc.OnOpen += Ready;
                if (dc.ReadyState == "open") Ready();
            };
            meeting.Client = new TrackerSignalingClient(trackerUrl, RandomNumberGenerator.GetBytes(20), configureSocket);
            meeting.Client.Subscribe(meeting.Room, handler);
            if (useTrackerTurn) handler.ConfigProvider = () => TrackerTurn.Merge(config, meeting.Client?.TurnCredentials);
            try
            {
                if (useTrackerTurn)
                {
                    // Pairing goes ahead without TURN when the tracker has none (the devices may well reach each other directly).
                    await TrackerTurn.PrepareAsync(meeting.Client, meeting.Room, null, cancellationToken);
                    await meeting.Client.AnnounceAsync(meeting.Room, new AnnounceOptions { NumWant = makeOffer ? 1 : 0 }, cancellationToken);
                }
                else await meeting.Client.AnnounceAsync(meeting.Room, new AnnounceOptions { Event = "started", NumWant = makeOffer ? 1 : 0 }, cancellationToken);
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                cts.CancelAfter(wait);
                try { await opened.Task.WaitAsync(cts.Token); }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }
                if (meeting.Channel == null)
                {
                    static string D(IRTCPeerConnection pc)
                    {
                        try
                        {
                            return $"connection {pc.ConnectionState}, ice {pc.IceConnectionState}" +
                                (pc is SpawnDev.RTC.Desktop.DesktopRTCPeerConnection d ? $" [{d.GetIceDiagnostics()}]" : "");
                        }
                        catch (Exception ex) { return "unavailable: " + ex.Message; } // a closed browser connection may not answer
                    }
                    meeting.Diagnostics = $"{made.Count} connection(s) made" +
                        (useTrackerTurn ? $", TURN credentials {(meeting.Client.TurnCredentials != null ? "issued" : "NOT issued")}" : "") +
                        string.Concat(made.Select((pc, i) => $"; #{i + 1}: {D(pc)}"));
                }
            }
            catch
            {
                await meeting.DisposeAsync();
                throw;
            }
            return meeting;
        }
    }
}
