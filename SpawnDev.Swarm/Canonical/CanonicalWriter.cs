using System.Buffers.Binary;
using System.Text;

namespace SpawnDev.Swarm.Canonical
{
    /// <summary>
    /// Writes the one canonical binary form that every signed Swarm structure uses. Nothing signed is ever JSON.
    /// <para>Rules (PLAN-Swarm.md, "Canonical bytes"):</para>
    /// <list type="bullet">
    /// <item>A structure starts with its domain-separation tag (<see cref="Tag"/>).</item>
    /// <item>Integers are little-endian at a fixed width.</item>
    /// <item>Byte strings and UTF-8 strings are prefixed with their length as a u32.</item>
    /// <item>Lists are prefixed with their count as a u32.</item>
    /// <item>An optional field is a present-flag byte (0 or 1), followed by the value when present.</item>
    /// </list>
    /// The same inputs give the same bytes on every platform; the tests check a hand-built vector on both lanes.
    /// </summary>
    public sealed class CanonicalWriter
    {
        private readonly MemoryStream _stream = new();
        private readonly byte[] _scratch = new byte[8];

        /// <summary>Starts a structure with its domain-separation tag, written as a length-prefixed UTF-8 string.</summary>
        public CanonicalWriter Tag(string domainTag)
        {
            if (string.IsNullOrEmpty(domainTag)) throw new ArgumentException("A domain tag is required.", nameof(domainTag));
            return String(domainTag);
        }

        /// <summary>Writes one byte.</summary>
        public CanonicalWriter U8(byte value) { _stream.WriteByte(value); return this; }

        /// <summary>Writes a u16, little-endian.</summary>
        public CanonicalWriter U16(ushort value) { BinaryPrimitives.WriteUInt16LittleEndian(_scratch, value); _stream.Write(_scratch, 0, 2); return this; }

        /// <summary>Writes a u32, little-endian.</summary>
        public CanonicalWriter U32(uint value) { BinaryPrimitives.WriteUInt32LittleEndian(_scratch, value); _stream.Write(_scratch, 0, 4); return this; }

        /// <summary>Writes a u64, little-endian.</summary>
        public CanonicalWriter U64(ulong value) { BinaryPrimitives.WriteUInt64LittleEndian(_scratch, value); _stream.Write(_scratch, 0, 8); return this; }

        /// <summary>Writes an i64, little-endian two's complement.</summary>
        public CanonicalWriter I64(long value) { BinaryPrimitives.WriteInt64LittleEndian(_scratch, value); _stream.Write(_scratch, 0, 8); return this; }

        /// <summary>Writes a boolean as one byte, 0 or 1.</summary>
        public CanonicalWriter Bool(bool value) => U8(value ? (byte)1 : (byte)0);

        /// <summary>Writes a byte string: a u32 length, then the bytes.</summary>
        public CanonicalWriter Bytes(ReadOnlySpan<byte> value)
        {
            U32((uint)value.Length);
            _stream.Write(value);
            return this;
        }

        /// <summary>Writes a UTF-8 string: a u32 byte length, then the UTF-8 bytes.</summary>
        public CanonicalWriter String(string value)
        {
            ArgumentNullException.ThrowIfNull(value);
            return Bytes(Encoding.UTF8.GetBytes(value));
        }

        /// <summary>Writes a list: a u32 count, then each item through <paramref name="writeItem"/>.</summary>
        public CanonicalWriter List<T>(IReadOnlyCollection<T> items, Action<CanonicalWriter, T> writeItem)
        {
            ArgumentNullException.ThrowIfNull(items);
            U32((uint)items.Count);
            foreach (var item in items) writeItem(this, item);
            return this;
        }

        /// <summary>Writes an optional value: a present flag, then the value when present.</summary>
        public CanonicalWriter Optional<T>(T? value, Action<CanonicalWriter, T> writeValue) where T : class
        {
            Bool(value != null);
            if (value != null) writeValue(this, value);
            return this;
        }

        /// <summary>Writes an optional value type: a present flag, then the value when present.</summary>
        public CanonicalWriter Optional<T>(T? value, Action<CanonicalWriter, T> writeValue) where T : struct
        {
            Bool(value.HasValue);
            if (value.HasValue) writeValue(this, value.Value);
            return this;
        }

        /// <summary>
        /// Writes an extension list, the forward-compatibility field (Data and Seven, 2026-11-30): a u32 count, then each entry as a u16
        /// tag and a byte string. Put it LAST in a message, just before the reader's End(), so a newer sender can add entries an older
        /// receiver skips. Tags must be strictly ascending (no duplicates), so the encoding stays unique; the count and the total
        /// value bytes are bounded. Null writes an empty list.
        /// </summary>
        public CanonicalWriter Extensions(IReadOnlyList<CanonicalExtension>? extensions,
            int maxCount = CanonicalExtension.DefaultMaxCount, int maxBytes = CanonicalExtension.DefaultMaxBytes)
        {
            var list = extensions ?? Array.Empty<CanonicalExtension>();
            if (list.Count > maxCount) throw new ArgumentException($"{list.Count} extensions exceed the limit of {maxCount}.", nameof(extensions));
            long total = 0;
            for (int i = 0; i < list.Count; i++)
            {
                if (i > 0 && list[i].Tag <= list[i - 1].Tag) throw new ArgumentException("Extension tags must be strictly ascending.", nameof(extensions));
                total += list[i].Value.Length;
            }
            if (total > maxBytes) throw new ArgumentException($"{total} extension bytes exceed the limit of {maxBytes}.", nameof(extensions));
            U32((uint)list.Count);
            foreach (var e in list) { U16(e.Tag); Bytes(e.Value.Span); }
            return this;
        }

        /// <summary>The canonical bytes written so far.</summary>
        public byte[] ToArray() => _stream.ToArray();
    }
}
