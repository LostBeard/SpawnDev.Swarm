using SpawnDev.Swarm.Canonical;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    public abstract partial class SwarmTestBase
    {
        /// <summary>
        /// Every field type against a byte vector built by hand from the spec. The same expectation runs on the browser
        /// and desktop lanes, so passing on both proves the two platforms produce identical bytes.
        /// </summary>
        [TestMethod]
        public async Task Canonical_KnownVector_MatchesSpec()
        {
            var bytes = new CanonicalWriter()
                .Tag("t")
                .U8(0x01)
                .U16(0x0203)
                .U32(0x04050607)
                .U64(0x08090A0B0C0D0E0F)
                .I64(-2)
                .Bytes(new byte[] { 0xAA, 0xBB })
                .String("é")
                .List(new byte[] { 1, 2 }, (w, b) => w.U8(b))
                .Optional<string>(null, (w, s) => w.String(s))
                .Optional<string>("x", (w, s) => w.String(s))
                .Bool(true)
                .ToArray();

            var expected = new byte[]
            {
                0x01,0x00,0x00,0x00, 0x74,                       // tag "t"
                0x01,                                            // u8
                0x03,0x02,                                       // u16 LE
                0x07,0x06,0x05,0x04,                             // u32 LE
                0x0F,0x0E,0x0D,0x0C,0x0B,0x0A,0x09,0x08,         // u64 LE
                0xFE,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,         // i64 -2
                0x02,0x00,0x00,0x00, 0xAA,0xBB,                  // bytes
                0x02,0x00,0x00,0x00, 0xC3,0xA9,                  // string "é" as UTF-8
                0x02,0x00,0x00,0x00, 0x01,0x02,                  // list of two u8
                0x00,                                            // optional absent
                0x01, 0x01,0x00,0x00,0x00, 0x78,                 // optional present "x"
                0x01,                                            // bool true
            };
            Expect(bytes.AsSpan().SequenceEqual(expected), $"Canonical bytes differ from the spec vector.\n got      {Hex(bytes)}\n expected {Hex(expected)}");
            await Task.CompletedTask;
        }

        /// <summary>Values written are read back exactly, and the reader consumes every byte.</summary>
        [TestMethod]
        public async Task Canonical_RoundTrip()
        {
            var bytes = new CanonicalWriter().Tag("rt").U16(7).U64(ulong.MaxValue).I64(long.MinValue).Bytes(new byte[] { 9, 8, 7 }).String("hive").Bool(false).ToArray();
            var r = new CanonicalReader(bytes).ExpectTag("rt");
            Expect(r.U16() == 7, "u16");
            Expect(r.U64() == ulong.MaxValue, "u64");
            Expect(r.I64() == long.MinValue, "i64");
            Expect(r.Bytes().AsSpan().SequenceEqual(new byte[] { 9, 8, 7 }), "bytes");
            Expect(r.String() == "hive", "string");
            Expect(r.Bool() == false, "bool");
            r.End();
            await Task.CompletedTask;
        }

        /// <summary>
        /// The reader is strict: each malformation is rejected. Two different byte strings must never decode to the same
        /// value, because the verifier re-encodes what it decoded and checks the signature against that.
        /// </summary>
        [TestMethod]
        public async Task Canonical_Reader_RejectsMalformed()
        {
            var valid = new CanonicalWriter().Tag("t").Bool(true).ToArray();

            void MustReject(string what, Action read)
            {
                try { read(); }
                catch (CanonicalFormatException) { return; }
                throw new Exception($"The reader accepted {what}");
            }

            MustReject("trailing bytes", () => { var r = new CanonicalReader(valid.Concat(new byte[] { 0 }).ToArray()).ExpectTag("t"); r.Bool(); r.End(); });
            MustReject("a truncated field", () => new CanonicalReader(valid.AsMemory(0, valid.Length - 1)).ExpectTag("t").Bool());
            MustReject("a boolean byte of 2", () => new CanonicalReader(new CanonicalWriter().Tag("t").U8(2).ToArray()).ExpectTag("t").Bool());
            MustReject("the wrong tag", () => new CanonicalReader(valid).ExpectTag("u"));
            MustReject("invalid UTF-8", () => new CanonicalReader(new CanonicalWriter().Bytes(new byte[] { 0xC3, 0x28 }).ToArray()).String());
            MustReject("a length over the limit", () => new CanonicalReader(new CanonicalWriter().U32(1000).ToArray(), maxLength: 999).Bytes());
            await Task.CompletedTask;
        }
    }
}
