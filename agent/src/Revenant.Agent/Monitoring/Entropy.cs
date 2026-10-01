namespace Revenant.Agent.Monitoring;

/// <summary>Shannon entropy helpers. High entropy in freshly written files is a ransomware tell.</summary>
public static class Entropy
{
    /// <summary>Normalised Shannon entropy of a byte buffer, in [0, 1] (bits per byte / 8).</summary>
    public static double Normalised(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0)
        {
            return 0.0;
        }

        Span<int> counts = stackalloc int[256];
        foreach (var b in data)
        {
            counts[b]++;
        }

        double bits = 0.0;
        double length = data.Length;
        foreach (var count in counts)
        {
            if (count == 0)
            {
                continue;
            }

            double p = count / length;
            bits -= p * Math.Log2(p);
        }

        return bits / 8.0; // 8 bits per byte is the maximum
    }
}
