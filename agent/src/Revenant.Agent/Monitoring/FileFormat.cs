namespace Revenant.Agent.Monitoring;

/// <summary>
/// Recognises common file formats by their first bytes. Office documents, PDFs, photos and archives
/// are compressed, so they look as random as encrypted data; what encryption destroys is their
/// format. The server compares the format of a new version with that of the one before it.
/// </summary>
public static class FileFormat
{
    private static readonly (string Name, int Offset, byte[] Bytes)[] Known =
    [
        ("zip", 0, [0x50, 0x4B, 0x03, 0x04]), // also docx, xlsx, pptx, odt, jar
        ("ole", 0, [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]), // doc, xls, password-protected docx
        ("pdf", 0, "%PDF-"u8.ToArray()),
        ("jpeg", 0, [0xFF, 0xD8, 0xFF]),
        ("png", 0, [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),
        ("gif", 0, "GIF8"u8.ToArray()),
        ("gzip", 0, [0x1F, 0x8B, 0x08]),
        ("7z", 0, [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]),
        ("rar", 0, "Rar!"u8.ToArray()),
        ("xz", 0, [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]),
        ("bzip2", 0, "BZh"u8.ToArray()),
        ("riff", 0, "RIFF"u8.ToArray()), // webp, wav, avi
        ("ogg", 0, "OggS"u8.ToArray()),
        ("mp3", 0, "ID3"u8.ToArray()),
        ("mkv", 0, [0x1A, 0x45, 0xDF, 0xA3]),
        ("mp4", 4, "ftyp"u8.ToArray()), // also mov, heic
    ];

    /// <summary>The format's name, or an empty string when the first bytes match none.</summary>
    public static string Of(ReadOnlySpan<byte> head)
    {
        foreach (var (name, offset, bytes) in Known)
        {
            if (head.Length >= offset + bytes.Length && head.Slice(offset, bytes.Length).SequenceEqual(bytes))
            {
                return name;
            }
        }

        return "";
    }
}
