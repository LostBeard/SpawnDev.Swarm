using SpawnDev.RTC;
using SpawnDev.RTC.Signaling;

namespace SpawnDev.Swarm.Transport
{
    /// <summary>
    /// TURN credentials from the tracker a device signals through (SpawnDev.RTC 2.5.5+ trackers that issue them, e.g. the SpawnDev
    /// hub). The tracker issues them only on the device's OWN announce socket, for that socket's peer id, and a tracker-gated TURN
    /// server accepts them only while that peer stays announced, so only the component holding the tracker client can get them
    /// (Lore, for SpawnGen).
    /// </summary>
    public static class TrackerTurn
    {
        /// <summary>
        /// Announces without offers (the tracker issues credentials only to an announced peer), then asks for credentials and keeps
        /// them fresh. A tracker that does not offer them, or refuses, is reported through <paramref name="warn"/> and connections go
        /// ahead without TURN. The caller then announces with its offers, so even the first connections get TURN.
        /// </summary>
        public static async Task PrepareAsync(TrackerSignalingClient client, RoomKey room, Action<string>? warn, CancellationToken ct)
        {
            await client.AnnounceAsync(room, new AnnounceOptions { Event = "started", NumWant = 0 }, ct).ConfigureAwait(false);
            try { await client.RequestTurnCredentialsAsync(keepFresh: true, ct: ct).ConfigureAwait(false); }
            catch (Exception ex) when (ex is InvalidOperationException or TimeoutException)
            {
                warn?.Invoke($"No TURN from the tracker; connecting without it: {ex.Message}");
            }
        }

        /// <summary>
        /// The app's config with the tracker's current credentials ADDED to its ICE servers (its own STUN/TURN entries stay), or the
        /// app's config unchanged when there are none. A copy: the app's object is never modified.
        /// </summary>
        public static RTCPeerConnectionConfig? Merge(RTCPeerConnectionConfig? app, TrackerTurnCredentials? credentials)
        {
            if (credentials is not { Urls.Count: > 0 }) return app;
            // Clone, not reflection: reflecting on object.MemberwiseClone comes back null in a trimmed browser build.
            var config = app?.Clone() ?? new RTCPeerConnectionConfig();
            var turn = new RTCIceServerConfig { Urls = credentials.Urls.ToArray(), Username = credentials.Username, Credential = credentials.Credential };
            config.IceServers = (app?.IceServers ?? Array.Empty<RTCIceServerConfig>()).Append(turn).ToArray();
            return config;
        }
    }
}
