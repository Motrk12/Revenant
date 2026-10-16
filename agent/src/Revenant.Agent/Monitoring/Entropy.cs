namespace Revenant.Agent.Monitoring;

/// <summary>Shannon entropy helpers. High entropy in freshly written files is a ransomware tell.</summary>
public static class Entropy
{
    /// <summary>
    /// Bytes per storage write operation in the RanSAP traces the behaviour model learned from: the
    /// median write there is exactly one 4 KB block. A file write is described in those units.
    /// </summary>
    public const int BlockSize = 4096;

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

    /// <summary>
    /// Describe a written buffer the way the storage layer sees it: as 4 KB blocks, each with its own
    /// entropy. Whole-file entropy would differ from what RanSAP measured per write.
    /// </summary>
    public static WriteProfile Blocks(ReadOnlySpan<byte> data, double highThreshold)
    {
        int blocks = 0, high = 0;
        double sum = 0.0;
        for (var offset = 0; offset < data.Length; offset += BlockSize)
        {
            var e = Normalised(data.Slice(offset, Math.Min(BlockSize, data.Length - offset)));
            blocks++;
            sum += e;
            if (e >= highThreshold)
            {
                high++;
            }
        }

        return new WriteProfile(blocks, sum, high);
    }
}

/// <summary>A file write as 4 KB blocks: how many, their summed entropy, and how many were high.</summary>
public readonly record struct WriteProfile(int Blocks, double EntropySum, int HighEntropyBlocks);
