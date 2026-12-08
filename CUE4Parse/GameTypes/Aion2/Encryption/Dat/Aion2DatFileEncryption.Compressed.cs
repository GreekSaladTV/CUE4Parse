using System.Buffers.Binary;
using CUE4Parse.Encryption.Aes;
using CUE4Parse.UE4.Exceptions;
using GenericReader;

namespace CUE4Parse.GameTypes.Aion2.Encryption.Aes;

// Compressed DataTable / L10N headers are four int32 fields stored in a per-client-version
// order: fields[perm[i]] = reads[i], fields = [EncType, RawSize, PackedSize, AlignedSize].
// The order is derived from the version context, but some builds (e.g. TW b_c8cbcc16c203)
// don't match the derivation. Try the derived order first, then the last order that worked,
// then every order; accept one only if the sizes are consistent AND LZ4 decodes to exactly
// RawSize — a wrong order cannot pass that check.
public sealed partial class Aion2DatFileEncryption
{
    private static readonly byte[] _legacyPermutation = [2, 0, 3, 1];
    private static byte[]? _learnedPermutation;
    private static readonly byte[][] _allPermutations = BuildAllPermutations();

    private static byte[][] BuildAllPermutations()
    {
        var list = new List<byte[]>(24);
        for (byte a = 0; a < 4; a++)
        for (byte b = 0; b < 4; b++)
        for (byte c = 0; c < 4; c++)
        for (byte d = 0; d < 4; d++)
            if (a != b && a != c && a != d && b != c && b != d && c != d)
                list.Add([a, b, c, d]);
        return list.ToArray();
    }

    private static byte[] GetDerivedPermutation()
    {
        if (!_useHeaderPermutation) return _legacyPermutation;
        return ComputeVersionPermutation();
    }

    private static bool LooksCompressed(ReadOnlySpan<byte> header)
    {
        for (var i = 0; i < 4; i++)
            if (BinaryPrimitives.ReadInt32LittleEndian(header[(i * 4)..]) == (int) EEncryptionType.CompressedAES)
                return true;
        return false;
    }

    private static IEnumerable<byte[]> PermutationCandidates()
    {
        yield return GetDerivedPermutation();
        if (_learnedPermutation is { } learned) yield return learned;
        foreach (var p in _allPermutations) yield return p;
    }

    private static byte[] DecryptCompressedPayload(byte[] headerBytes, GenericBufferReader Ar, FAesKey key, string what)
    {
        Span<int> reads = stackalloc int[4];
        for (var i = 0; i < 4; i++)
            reads[i] = BinaryPrimitives.ReadInt32LittleEndian(headerBytes.AsSpan(i * 4));

        var start = Ar.Position;
        var remaining = Ar.Length - start;
        var tried = new HashSet<int>();
        var decrypted = new Dictionary<int, byte[]>();
        Span<int> fields = stackalloc int[4];

        foreach (var perm in PermutationCandidates())
        {
            if (!tried.Add(perm[0] | perm[1] << 2 | perm[2] << 4 | perm[3] << 6)) continue;
            for (var i = 0; i < 4; i++) fields[perm[i]] = reads[i];

            if (fields[0] != (int) EEncryptionType.CompressedAES) continue;
            int raw = fields[1], packed = fields[2], aligned = fields[3];
            // Payload offset (0x00/0x10/0x20/0x30) is resolved by DecodeLz4Payload, which skips
            // offsets that don't fit and only accepts an exact decode to RawSize. TW b_c8cbcc16c203
            // has AlignedSize == align16(PackedSize) + 0x10, so the old "packed <= aligned - 0x20"
            // bound rejected every table.
            if (aligned < 0x10 || aligned > remaining || aligned % 16 != 0 ||
                packed <= 0 || packed > aligned || raw <= 0 || raw > 1 << 30)
                continue;

            if (!decrypted.TryGetValue(aligned, out var plain))
            {
                Ar.Position = start;
                plain = Ar.ReadArray<byte>(aligned).Decrypt(key);
                decrypted[aligned] = plain;
            }

            byte[] output;
            try
            {
                output = DecodeLz4Payload(plain, packed, raw, what);
            }
            catch (ParserException)
            {
                continue;
            }
            catch (Exception)
            {
                continue;
            }

            _learnedPermutation = perm.ToArray();
            Ar.Position = start + aligned;
            return output;
        }

        Ar.Position = start;
        var head = decrypted.Count > 0
            ? " plain[0..48]=" + Convert.ToHexString(decrypted.Values.First().AsSpan(0, Math.Min(48, decrypted.Values.First().Length)))
            : "";
        throw new ParserException($"Invalid AION2 {what} payload sizes (no header field order decodes; reads=[{reads[0]},{reads[1]},{reads[2]},{reads[3]}] remaining={remaining} derived=[{string.Join(",", GetDerivedPermutation())}]{head})");
    }
}
