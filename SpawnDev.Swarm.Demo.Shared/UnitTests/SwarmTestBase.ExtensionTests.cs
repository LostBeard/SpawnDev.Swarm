using System.Runtime.InteropServices;
using SpawnDev.Swarm.Canonical;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>The extension list (forward compatibility for every wire built on Swarm's canonical encoding) and BytesSlice.</summary>
    public abstract partial class SwarmTestBase
    {
        /// <summary>
        /// A message written with an extension list round-trips: an older reader that knows only tag 2 finds it and skips the others,
        /// values are slices of the input (no copy), an empty list costs four bytes, and a newer field after the known ones no longer
        /// breaks the reader because it reads Extensions() last, then End().
        /// </summary>
        [TestMethod]
        public void Canonical_Extensions_RoundTripAndUnknownSkipped()
        {
            var ext = new[]
            {
                new CanonicalExtension(1, new byte[] { 1 }),
                new CanonicalExtension(2, new byte[] { 2, 2 }),
                new CanonicalExtension(700, new byte[] { 7, 7, 7 }),
            };
            var bytes = new CanonicalWriter().Tag("t").U32(5).Extensions(ext).ToArray();
            var r = new CanonicalReader(bytes).ExpectTag("t");
            Expect(r.U32() == 5, "field before the extensions");
            var list = r.Extensions();
            r.End();
            Expect(list.Count == 3 && list.Select(e => e.Tag).SequenceEqual(new ushort[] { 1, 2, 700 }), "tags");
            var known = list.Single(e => e.Tag == 2);
            Expect(known.Value.Span.SequenceEqual(new byte[] { 2, 2 }), "tag 2's value");
            Expect(MemoryMarshal.TryGetArray(known.Value, out var seg) && ReferenceEquals(seg.Array, bytes), "an extension value must be a slice of the input, not a copy");

            var empty = new CanonicalWriter().Tag("t").Extensions(null).ToArray();
            var r2 = new CanonicalReader(empty).ExpectTag("t");
            Expect(r2.Extensions().Count == 0, "empty list");
            r2.End();
            Expect(empty.Length == new CanonicalWriter().Tag("t").ToArray().Length + 4, "an empty list is a 4-byte count");

            var sliced = new CanonicalWriter().Bytes(new byte[] { 4, 5, 6 }).ToArray();
            var s = new CanonicalReader(sliced).BytesSlice();
            Expect(s.Span.SequenceEqual(new byte[] { 4, 5, 6 }) && MemoryMarshal.TryGetArray(s, out var seg2) && ReferenceEquals(seg2.Array, sliced), "BytesSlice must return a slice of the input");
        }

        /// <summary>
        /// The list stays canonical and bounded: the writer refuses tags out of order or duplicated, too many entries, or too many
        /// bytes; the reader refuses the same in hand-built input (CanonicalFormatException), so two byte strings never decode alike
        /// and an extension list cannot be used to bloat a message.
        /// </summary>
        [TestMethod]
        public void Canonical_Extensions_OrderAndBoundsEnforced()
        {
            static void Throws<T>(Action a, string what) where T : Exception
            {
                try { a(); } catch (T) { return; } catch (Exception ex) { throw new Exception($"{what}: expected {typeof(T).Name}, got {ex.GetType().Name}"); }
                throw new Exception($"{what}: nothing was thrown");
            }
            CanonicalExtension E(ushort tag, int n = 1) => new(tag, new byte[n]);
            Throws<ArgumentException>(() => new CanonicalWriter().Extensions(new[] { E(2), E(1) }), "writer: descending tags");
            Throws<ArgumentException>(() => new CanonicalWriter().Extensions(new[] { E(1), E(1) }), "writer: duplicate tags");
            Throws<ArgumentException>(() => new CanonicalWriter().Extensions(Enumerable.Range(1, 3).Select(i => E((ushort)i)).ToArray(), maxCount: 2), "writer: over the count");
            Throws<ArgumentException>(() => new CanonicalWriter().Extensions(new[] { E(1, 10), E(2, 10) }, maxBytes: 15), "writer: over the bytes");

            byte[] Raw(params (ushort Tag, int Len)[] entries)
            {
                var w = new CanonicalWriter().U32((uint)entries.Length);
                foreach (var (t, n) in entries) w.U16(t).Bytes(new byte[n]);
                return w.ToArray();
            }
            Throws<CanonicalFormatException>(() => new CanonicalReader(Raw((2, 1), (1, 1))).Extensions(), "reader: descending tags");
            Throws<CanonicalFormatException>(() => new CanonicalReader(Raw((1, 1), (1, 1))).Extensions(), "reader: duplicate tags");
            Throws<CanonicalFormatException>(() => new CanonicalReader(Raw((1, 1), (2, 1), (3, 1))).Extensions(maxCount: 2), "reader: over the count");
            Throws<CanonicalFormatException>(() => new CanonicalReader(Raw((1, 10), (2, 10))).Extensions(maxBytes: 15), "reader: over the bytes");
            Throws<CanonicalFormatException>(() => new CanonicalReader(new CanonicalWriter().U32(1).U16(1).U32(50).ToArray()).Extensions(), "reader: a value longer than the input");
        }
    }
}
