using System.Runtime.InteropServices;
using CUE4Parse.Encryption.Aes;
using CUE4Parse.GameTypes.Aion2.Objects;
using CUE4Parse.UE4.Exceptions;
using GenericReader;

namespace CUE4Parse.GameTypes.Aion2.Encryption.Aes;

public sealed partial class Aion2DatFileEncryption
{
    public static byte[] DecryptL10N(byte[] dat, string filePath)
    {
        using var Ar = new GenericBufferReader(dat);
        if (Ar.Length < 0x14 || Ar.Read<int>() != 2)
            throw new ParserException("AION2 L10N container is too small");

        var locale = GetL10NLocale(filePath);
        var seed = Blake3Hash($"L10NString_{locale}");

        var headerBytes = Ar.ReadArray<byte>(0x10);
        FAion2DatFileArchive.DecryptData(headerBytes, DeriveHeaderKey(seed, EHeaderType.Localization));
        if (!LooksCompressed(headerBytes))
            throw new ParserException($"Unsupported AION2 L10N encryption type '{ReadCompressedHeader(headerBytes).EncryptionType}'");
        if (!AesKeys.TryGetValue(seed, out var key))
            throw new ParserException("AION2 L10N encryption key not found in manifest");

        return DecryptCompressedPayload(headerBytes, Ar, key, "L10N");
    }

    private static string GetL10NLocale(string filePath)
    {
        var parts = filePath.Replace('\\', '/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2)
            return parts[^2];

        throw new ParserException($"Unable to derive AION2 L10N locale from '{filePath}'");
    }
}
