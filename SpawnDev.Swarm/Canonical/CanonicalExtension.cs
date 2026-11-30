namespace SpawnDev.Swarm.Canonical
{
    /// <summary>One entry of an extension list: a tag and its value bytes (see <see cref="CanonicalWriter.Extensions"/>).</summary>
    /// <param name="Tag">The extension's tag; a receiver that does not know it skips it.</param>
    /// <param name="Value">The extension's bytes (when read, a slice of the input).</param>
    public readonly record struct CanonicalExtension(ushort Tag, ReadOnlyMemory<byte> Value)
    {
        /// <summary>The default limit on entries in one extension list.</summary>
        public const int DefaultMaxCount = 32;
        /// <summary>The default limit on the total value bytes of one extension list.</summary>
        public const int DefaultMaxBytes = 64 * 1024;
    }
}
