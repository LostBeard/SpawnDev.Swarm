using ArrayBuffer = SpawnDev.SpawnJS.JSObjects.ArrayBuffer;
using Uint8Array = SpawnDev.SpawnJS.JSObjects.Uint8Array;

namespace SpawnDev.Swarm.Transport
{
    /// <summary>
    /// One frame as it came from the data channel: bytes in .NET's memory on desktop, a buffer in JavaScript's in the browser. There a file
    /// must not pass through .NET's memory, so a frame is copied over only when somebody asks for its bytes.
    /// </summary>
    internal sealed class WireFrame : IDisposable
    {
        /// <summary>How many bytes frames in JavaScript have been copied into .NET's memory (tests).</summary>
        internal static long BytesCopied;

        private readonly byte[]? _bytes;
        private readonly ArrayBuffer? _buffer;
        private byte[]? _head;

        public WireFrame(byte[] bytes) { _bytes = bytes; Length = bytes.Length; }
        public WireFrame(ArrayBuffer buffer) { _buffer = buffer; Length = (int)buffer.ByteLength; }

        public int Length { get; }

        /// <summary>The frame is still in JavaScript.</summary>
        public bool InJS => _buffer != null;

        /// <summary>The first bytes, at most <paramref name="length"/>. The frame stays where it is.</summary>
        public byte[] Head(int length)
        {
            if (_head != null) return _head;
            if (_bytes != null) return _head = _bytes[..Math.Min(length, Length)];
            using var view = new Uint8Array(_buffer!, 0, Math.Min(length, Length));
            _head = view.ReadBytes();
            Interlocked.Add(ref BytesCopied, _head.Length);
            return _head;
        }

        /// <summary>The whole frame in .NET's memory. The frame is used up.</summary>
        public byte[] TakeBytes()
        {
            if (_bytes != null) return _bytes;
            var bytes = _buffer!.ReadBytes();
            Interlocked.Add(ref BytesCopied, bytes.Length);
            Dispose();
            return bytes;
        }

        /// <summary>The bytes from <paramref name="start"/> on, in JavaScript: a view of the frame, not a copy.</summary>
        public Uint8Array View(int start) => new(_buffer!, start, Length - start);

        public void Dispose() => _buffer?.Dispose();
    }
}
