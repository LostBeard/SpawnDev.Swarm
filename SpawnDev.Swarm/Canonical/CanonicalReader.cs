using System.Buffers.Binary;
using System.Text;

namespace SpawnDev.Swarm.Canonical
{
    /// <summary>Thrown when bytes are not a valid canonical encoding: truncated, malformed, oversized, or followed by extra bytes.</summary>
    public sealed class CanonicalFormatException : Exception
    {
        /// <summary>Creates the exception with a description of what was wrong.</summary>
        public CanonicalFormatException(string message) : base(message) { }
    }

    /// <summary>
    /// Reads bytes written by <see cref="CanonicalWriter"/>. It is strict: a wrong tag, a truncated field, an oversized
    /// length, an invalid flag byte, invalid UTF-8, or trailing bytes after <see cref="End"/> all throw
    /// <see cref="CanonicalFormatException"/>. Strictness matters because a verifier re-encodes what it decoded and checks
    /// the signature against those bytes, so two different byte strings must never decode to the same value.
    /// </summary>
    public sealed class CanonicalReader
    {
        private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
        private readonly ReadOnlyMemory<byte> _data;
        private int _pos;

        /// <summary>The largest single byte string or list count this reader accepts, so hostile input cannot force a huge allocation.</summary>
        public int MaxLength { get; }

        /// <summary>Creates a reader over <paramref name="data"/>.</summary>
        public CanonicalReader(ReadOnlyMemory<byte> data, int maxLength = 16 * 1024 * 1024)
        {
            _data = data;
            MaxLength = maxLength;
        }

        private ReadOnlySpan<byte> Take(int count)
        {
            if (count < 0 || _pos + count > _data.Length) throw new CanonicalFormatException($"Truncated: needed {count} bytes at offset {_pos}, {_data.Length - _pos} left.");
            var span = _data.Span.Slice(_pos, count);
            _pos += count;
            return span;
        }

        /// <summary>Reads a domain tag and checks that it is exactly <paramref name="expected"/>.</summary>
        public CanonicalReader ExpectTag(string expected)
        {
            var tag = String();
            if (tag != expected) throw new CanonicalFormatException($"Expected tag '{expected}', found '{tag}'.");
            return this;
        }

        /// <summary>Reads one byte.</summary>
        public byte U8() => Take(1)[0];

        /// <summary>Reads a little-endian u16.</summary>
        public ushort U16() => BinaryPrimitives.ReadUInt16LittleEndian(Take(2));

        /// <summary>Reads a little-endian u32.</summary>
        public uint U32() => BinaryPrimitives.ReadUInt32LittleEndian(Take(4));

        /// <summary>Reads a little-endian u64.</summary>
        public ulong U64() => BinaryPrimitives.ReadUInt64LittleEndian(Take(8));

        /// <summary>Reads a little-endian i64.</summary>
        public long I64() => BinaryPrimitives.ReadInt64LittleEndian(Take(8));

        /// <summary>Reads a boolean byte. Anything other than 0 or 1 is rejected.</summary>
        public bool Bool()
        {
            var b = U8();
            if (b > 1) throw new CanonicalFormatException($"Invalid boolean byte {b} at offset {_pos - 1}.");
            return b == 1;
        }

        private int Length()
        {
            var len = U32();
            if (len > (uint)MaxLength) throw new CanonicalFormatException($"Length {len} exceeds the limit of {MaxLength}.");
            return (int)len;
        }

        /// <summary>Reads a length-prefixed byte string.</summary>
        public byte[] Bytes() => Take(Length()).ToArray();

        /// <summary>Reads a length-prefixed UTF-8 string. Invalid UTF-8 is rejected.</summary>
        public string String()
        {
            var bytes = Take(Length());
            try { return StrictUtf8.GetString(bytes); }
            catch (DecoderFallbackException) { throw new CanonicalFormatException("Invalid UTF-8 in a string field."); }
        }

        /// <summary>Reads a count-prefixed list.</summary>
        public List<T> List<T>(Func<CanonicalReader, T> readItem)
        {
            var count = Length();
            var list = new List<T>(Math.Min(count, 1024));
            for (int i = 0; i < count; i++) list.Add(readItem(this));
            return list;
        }

        /// <summary>Reads an optional reference value.</summary>
        public T? OptionalRef<T>(Func<CanonicalReader, T> readValue) where T : class => Bool() ? readValue(this) : null;

        /// <summary>Reads an optional value type.</summary>
        public T? OptionalValue<T>(Func<CanonicalReader, T> readValue) where T : struct => Bool() ? readValue(this) : null;

        /// <summary>Requires that every byte was consumed. Trailing bytes are rejected.</summary>
        public void End()
        {
            if (_pos != _data.Length) throw new CanonicalFormatException($"{_data.Length - _pos} trailing bytes after the structure.");
        }
    }
}
