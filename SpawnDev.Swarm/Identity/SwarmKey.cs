using SpawnDev.Swarm.Canonical;
using SpawnDev.SpawnJS.Cryptography;

namespace SpawnDev.Swarm.Identity
{
    /// <summary>Signature algorithms a Swarm signature can carry. Only <see cref="Ed25519"/> exists today; WebAuthn comes later.</summary>
    public enum SignatureAlgorithm : byte
    {
        /// <summary>Ed25519 (RFC 8032) over the canonical bytes.</summary>
        Ed25519 = 1,
    }

    /// <summary>
    /// An Ed25519 key used by a swarm: an owner key, which signs the registry, or a device key, which proves membership in
    /// the handshake. A key is identified by its raw 32-byte public key (<see cref="PublicKey"/>); that is what the
    /// registry stores and what the canonical bytes carry.
    /// </summary>
    public sealed class SwarmKey
    {
        /// <summary>The 12-byte DER prefix of an Ed25519 SubjectPublicKeyInfo; the raw 32-byte key follows it.</summary>
        private static readonly byte[] SpkiPrefix = { 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00 };

        private readonly IPortableCrypto _crypto;
        private readonly PortableEd25519Key _key;

        /// <summary>The raw 32-byte Ed25519 public key.</summary>
        public byte[] PublicKey { get; }

        /// <summary>True when this instance holds the private key and can sign.</summary>
        public bool CanSign { get; }

        /// <summary>
        /// The platform key itself, so a caller can hand it to key storage (in a browser, a NON-extractable CryptoKey stored as is in
        /// IndexedDB keeps WebCrypto's protection; exporting it would not). Restore it with <see cref="FromKeyAsync"/>.
        /// </summary>
        public PortableEd25519Key Key => _key;

        private SwarmKey(IPortableCrypto crypto, PortableEd25519Key key, byte[] publicKey, bool canSign)
        {
            _crypto = crypto;
            _key = key;
            PublicKey = publicKey;
            CanSign = canSign;
        }

        /// <summary>Generates a new key pair. Pass <paramref name="extractable"/> false to keep the private key in the platform's key store where supported.</summary>
        public static async Task<SwarmKey> GenerateAsync(IPortableCrypto crypto, bool extractable = false)
        {
            var key = await crypto.GenerateEd25519Key(extractable);
            var spki = await crypto.ExportPublicKeySpki(key);
            return new SwarmKey(crypto, key, RawFromSpki(spki), canSign: true);
        }

        /// <summary>Imports a public-only key from its raw 32-byte form, for verifying.</summary>
        public static async Task<SwarmKey> FromPublicKeyAsync(IPortableCrypto crypto, byte[] rawPublicKey)
        {
            if (rawPublicKey is not { Length: 32 }) throw new ArgumentException("An Ed25519 public key is 32 bytes.", nameof(rawPublicKey));
            var key = await crypto.ImportEd25519Key(SpkiFromRaw(rawPublicKey), extractable: true);
            return new SwarmKey(crypto, key, (byte[])rawPublicKey.Clone(), canSign: false);
        }

        /// <summary>
        /// Exports the private key as PKCS#8, so a device can keep one identity across runs (store it as a secret; anyone holding it
        /// is that device). Only a key generated or imported with <c>extractable: true</c> can be exported; the platform refuses
        /// otherwise. Pair it with <see cref="PublicKey"/> and restore with <see cref="FromPrivateKeyAsync"/>. Meant for desktop: in a browser
        /// it needs an extractable key, which gives up WebCrypto's protection of the private key (PLAN-Swarm open item 2c tracks a per-platform
        /// save/load that keeps browser keys non-extractable).
        /// </summary>
        public Task<byte[]> ExportPrivateKeyAsync()
        {
            if (!CanSign) throw new InvalidOperationException("This key is public-only and has no private key to export.");
            return _crypto.ExportPrivateKeyPkcs8(_key);
        }

        /// <summary>
        /// Restores a signing key from its PKCS#8 private key (<see cref="ExportPrivateKeyAsync"/>) and raw 32-byte public key. A
        /// test signature is checked against <paramref name="rawPublicKey"/>, so a private key that does not belong to that public
        /// key is refused here (<see cref="ArgumentException"/>) instead of producing signatures every peer rejects.
        /// </summary>
        public static async Task<SwarmKey> FromPrivateKeyAsync(IPortableCrypto crypto, byte[] privateKeyPkcs8, byte[] rawPublicKey, bool extractable = false)
        {
            if (rawPublicKey is not { Length: 32 }) throw new ArgumentException("An Ed25519 public key is 32 bytes.", nameof(rawPublicKey));
            if (privateKeyPkcs8 is not { Length: > 0 }) throw new ArgumentException("The PKCS#8 private key is empty.", nameof(privateKeyPkcs8));
            var key = await crypto.ImportEd25519Key(SpkiFromRaw(rawPublicKey), privateKeyPkcs8, extractable);
            var restored = new SwarmKey(crypto, key, (byte[])rawPublicKey.Clone(), canSign: true);
            var probe = System.Text.Encoding.ASCII.GetBytes("SpawnDev.Swarm.SwarmKey.FromPrivateKeyAsync probe");
            if (!await VerifyAsync(crypto, rawPublicKey, probe, await restored.SignAsync(probe)))
                throw new ArgumentException("The private key does not match the public key.", nameof(privateKeyPkcs8));
            return restored;
        }

        /// <summary>
        /// Wraps a SIGNING platform key that was stored as is (for example a non-extractable browser CryptoKey reloaded from
        /// IndexedDB). The public key is read from the key itself, and a test signature must verify under it: a key that cannot
        /// sign (public-only) is refused with <see cref="ArgumentException"/>; use <see cref="FromPublicKeyAsync"/> for those.
        /// The key is not copied or exported, so a non-extractable key stays non-extractable.
        /// </summary>
        public static async Task<SwarmKey> FromKeyAsync(IPortableCrypto crypto, PortableEd25519Key key)
        {
            ArgumentNullException.ThrowIfNull(key);
            if (!key.HasPrivateKey) throw new ArgumentException("The key is public-only and cannot sign; use FromPublicKeyAsync for a public-only key.", nameof(key));
            var publicKey = RawFromSpki(await crypto.ExportPublicKeySpki(key));
            var restored = new SwarmKey(crypto, key, publicKey, canSign: true);
            var probe = System.Text.Encoding.ASCII.GetBytes("SpawnDev.Swarm.SwarmKey.FromKeyAsync probe");
            byte[] signature;
            try { signature = await restored.SignAsync(probe); }
            catch (Exception ex) { throw new ArgumentException("The key cannot sign (no private key); use FromPublicKeyAsync for a public-only key.", nameof(key), ex); }
            if (!await VerifyAsync(crypto, publicKey, probe, signature))
                throw new ArgumentException("The key's signature does not verify under its own public key.", nameof(key));
            return restored;
        }

        /// <summary>
        /// Saves this key in the platform's key store under <paramref name="name"/> (SpawnJS.Cryptography 2.2.0), replacing any key
        /// saved under it. Browser: the key itself goes into IndexedDB and is never exported, so a non-extractable key stays
        /// non-extractable. Desktop: a per-user file (DPAPI on Windows). Names are 1 to 100 characters of [A-Za-z0-9._-], not
        /// starting with '.'. A public-only key can be saved too (for pinning a peer).
        /// </summary>
        public Task SaveAsync(string name) => _crypto.SaveEd25519KeyAsync(_key, name);

        /// <summary>
        /// Loads the key saved under <paramref name="name"/>, or null when none is. A key saved with its private key comes back as a
        /// signing key (checked as in <see cref="FromKeyAsync"/>); a public-only one comes back public-only (<see cref="CanSign"/> false).
        /// </summary>
        public static async Task<SwarmKey?> LoadAsync(IPortableCrypto crypto, string name)
        {
            var key = await crypto.LoadEd25519KeyAsync(name);
            if (key == null) return null;
            if (key.HasPrivateKey) return await FromKeyAsync(crypto, key);
            return new SwarmKey(crypto, key, RawFromSpki(await crypto.ExportPublicKeySpki(key)), canSign: false);
        }

        /// <summary>
        /// This device's key under <paramref name="name"/>: the saved one, or a new NON-extractable key that is saved first. Call it at
        /// every start, so the device keeps one identity and the registry need not change. Throws
        /// <see cref="InvalidOperationException"/> when a public-only key is saved under the name (it cannot be this device), and
        /// when the platform cannot store a non-extractable key (a browser without WebCrypto Ed25519 uses managed keys, which the
        /// store keeps only when extractable).
        /// </summary>
        public static async Task<SwarmKey> LoadOrCreateAsync(IPortableCrypto crypto, string name)
        {
            var existing = await LoadAsync(crypto, name);
            if (existing != null)
            {
                if (!existing.CanSign) throw new InvalidOperationException($"The key saved as '{name}' is public-only; it cannot be this device's key.");
                return existing;
            }
            var created = await GenerateAsync(crypto, extractable: false);
            await created.SaveAsync(name);
            return created;
        }

        /// <summary>Deletes the key saved under <paramref name="name"/>. True when one was deleted.</summary>
        public static Task<bool> DeleteAsync(IPortableCrypto crypto, string name) => crypto.DeleteKeyAsync(name);

        /// <summary>Signs canonical bytes.</summary>
        public Task<byte[]> SignAsync(byte[] canonicalBytes)
        {
            if (!CanSign) throw new InvalidOperationException("This key is public-only and cannot sign.");
            return _crypto.Sign(_key, canonicalBytes);
        }

        /// <summary>Verifies a signature over canonical bytes. A signature that is not 64 bytes is rejected without calling the platform.</summary>
        public async Task<bool> VerifyAsync(byte[] canonicalBytes, byte[] signature)
        {
            if (signature is not { Length: 64 }) return false;
            return await _crypto.Verify(_key, canonicalBytes, signature);
        }

        /// <summary>
        /// Verifies an Ed25519 signature by a raw public key, importing the key for this one check. A key the platform cannot import
        /// verifies nothing: false, never a throw. The key comes from a peer (a lease's signer, a relayed message's origin).
        /// SpawnJS.Cryptography 2.1.6 throws CryptographicException for a malformed SPKI at import; Swarm builds the SPKI from the raw
        /// 32 bytes, and on 2026-11-30 neither Chrome nor desktop refused any 32 bytes at import (off-curve keys simply fail to
        /// verify), so this catch is a defence, not a path the tests reach. Errors during verification itself still propagate.
        /// </summary>
        public static async Task<bool> VerifyAsync(IPortableCrypto crypto, byte[] rawPublicKey, byte[] canonicalBytes, byte[] signature)
        {
            if (rawPublicKey is not { Length: 32 } || signature is not { Length: 64 }) return false;
            SwarmKey key;
            try { key = await FromPublicKeyAsync(crypto, rawPublicKey); }
            catch (System.Security.Cryptography.CryptographicException) { return false; }
            return await key.VerifyAsync(canonicalBytes, signature);
        }

        /// <summary>
        /// The hive id: SHA-256 of the canonical encoding of the domain tag <c>SpawnDev.Swarm/v1/hive</c> and the ROOT owner
        /// public key. It never changes, even when the root key is rotated.
        /// </summary>
        public static Task<byte[]> HiveIdAsync(IPortableCrypto crypto, byte[] rootOwnerPublicKey)
        {
            var bytes = new CanonicalWriter().Tag(DomainTags.Hive).Bytes(rootOwnerPublicKey).ToArray();
            return crypto.Digest("SHA-256", bytes);
        }

        private static byte[] RawFromSpki(byte[] spki)
        {
            if (spki.Length != 44 || !spki.AsSpan(0, 12).SequenceEqual(SpkiPrefix)) throw new InvalidOperationException("Unexpected Ed25519 SPKI encoding from the platform.");
            return spki.AsSpan(12, 32).ToArray();
        }

        private static byte[] SpkiFromRaw(byte[] raw)
        {
            var spki = new byte[44];
            SpkiPrefix.CopyTo(spki, 0);
            raw.CopyTo(spki, 12);
            return spki;
        }
    }

    /// <summary>The domain-separation tags. Each signed structure has its own, so a signature over one can never be replayed as another.</summary>
    public static class DomainTags
    {
        /// <summary>Hive id derivation.</summary>
        public const string Hive = "SpawnDev.Swarm/v1/hive";
        /// <summary>The owner-signed registry.</summary>
        public const string Registry = "SpawnDev.Swarm/v1/registry";
        /// <summary>A root rotation record.</summary>
        public const string RootRotation = "SpawnDev.Swarm/v1/root-rotation";
        /// <summary>A root rotation record with an explicit signer and authorising registry seq (a co-owner takeover).</summary>
        public const string RootRotation2 = "SpawnDev.Swarm/v2/root-rotation";
        /// <summary>A rotation's comparison code (what a person matches between devices in a conflict).</summary>
        public const string RotationCode = "SpawnDev.Swarm/v1/rotation-code";
        /// <summary>A device's exported trust state.</summary>
        public const string TrustState = "SpawnDev.Swarm/v1/trust-state";
        /// <summary>The coordinator lease.</summary>
        public const string Lease = "SpawnDev.Swarm/v1/lease";
        /// <summary>A relayed message, signed by its origin.</summary>
        public const string Relay = "SpawnDev.Swarm/v1/relay";
    }
}
