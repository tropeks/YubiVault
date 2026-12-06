namespace YubiVault.Core.Age;

/// <summary>
/// Bech32 (BIP 173) as age uses it for keys: one case only, a checksum, and no 90-character
/// limit. Data is converted between 8-bit bytes and 5-bit groups.
/// </summary>
static class Bech32
{
    const string Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    static uint Polymod(ReadOnlySpan<byte> values)
    {
        ReadOnlySpan<uint> gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
        uint chk = 1;
        foreach (byte v in values)
        {
            uint top = chk >> 25;
            chk = (chk & 0x1ffffff) << 5 ^ v;
            for (int i = 0; i < 5; i++)
                if ((top >> i & 1) != 0)
                    chk ^= gen[i];
        }
        return chk;
    }

    static byte[] ExpandHrp(string hrp)
    {
        var result = new byte[hrp.Length * 2 + 1];
        for (int i = 0; i < hrp.Length; i++)
        {
            result[i] = (byte)(hrp[i] >> 5);
            result[i + hrp.Length + 1] = (byte)(hrp[i] & 31);
        }
        return result;
    }

    /// <summary>Encodes <paramref name="data"/> under <paramref name="hrp"/>, in lower case.</summary>
    public static string Encode(string hrp, ReadOnlySpan<byte> data)
    {
        hrp = hrp.ToLowerInvariant();
        byte[] values = ConvertBits(data, 8, 5, pad: true)!;
        byte[] check = [.. ExpandHrp(hrp), .. values, 0, 0, 0, 0, 0, 0];
        uint mod = Polymod(check) ^ 1;
        var chars = new char[hrp.Length + 1 + values.Length + 6];
        hrp.CopyTo(chars);
        chars[hrp.Length] = '1';
        for (int i = 0; i < values.Length; i++)
            chars[hrp.Length + 1 + i] = Charset[values[i]];
        for (int i = 0; i < 6; i++)
            chars[hrp.Length + 1 + values.Length + i] = Charset[(int)(mod >> 5 * (5 - i) & 31)];
        return new string(chars);
    }

    /// <summary>Decodes a Bech32 string; null if it is not valid.</summary>
    public static (string Hrp, byte[] Data)? Decode(string text)
    {
        if (text.Length < 8)
            return null;
        bool lower = false, upper = false;
        foreach (char c in text)
        {
            if (c < 33 || c > 126)
                return null;
            lower |= c is >= 'a' and <= 'z';
            upper |= c is >= 'A' and <= 'Z';
        }
        if (lower && upper)
            return null;
        text = text.ToLowerInvariant();
        int separator = text.LastIndexOf('1');
        if (separator < 1 || separator + 7 > text.Length)
            return null;
        string hrp = text[..separator];
        var values = new byte[text.Length - separator - 1];
        for (int i = 0; i < values.Length; i++)
        {
            int v = Charset.IndexOf(text[separator + 1 + i]);
            if (v < 0)
                return null;
            values[i] = (byte)v;
        }
        if (Polymod([.. ExpandHrp(hrp), .. values]) != 1)
            return null;
        byte[]? data = ConvertBits(values.AsSpan(0, values.Length - 6), 5, 8, pad: false);
        return data is null ? null : (hrp, data);
    }

    static byte[]? ConvertBits(ReadOnlySpan<byte> data, int from, int to, bool pad)
    {
        int acc = 0, bits = 0, maxv = (1 << to) - 1;
        var result = new List<byte>(data.Length * from / to + 1);
        foreach (byte value in data)
        {
            if (value >> from != 0)
                return null;
            acc = acc << from | value;
            bits += from;
            while (bits >= to)
            {
                bits -= to;
                result.Add((byte)(acc >> bits & maxv));
            }
        }
        if (pad)
        {
            if (bits > 0)
                result.Add((byte)(acc << to - bits & maxv));
        }
        else if (bits >= from || (acc << to - bits & maxv) != 0)
            return null;
        return [.. result];
    }
}
