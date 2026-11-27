using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using OpenXray.Core;

namespace OpenXray.Windows;

internal sealed record SavedProfile(Guid Id, string Name, byte[] File)
{
    public override string ToString() => Name;
}

internal sealed record SavedSettings(SavedProfile[] Profiles, Guid? Selected, BypassRules Bypass)
{
    public static SavedSettings Empty => new([], null, BypassRules.Empty);
}

internal sealed class ProfileStore
{
    internal static string AppFolder => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "OpenXray");
    private readonly string path = Path.Combine(AppFolder, "profiles.dat");

    internal SavedSettings Load()
    {
        if (!File.Exists(path))
            return SavedSettings.Empty;

        byte[] decrypted = ProtectedData.Unprotect(File.ReadAllBytes(path), null, DataProtectionScope.CurrentUser);
        try
        {
            return JsonSerializer.Deserialize<SavedSettings>(decrypted) ?? throw new InvalidDataException("The saved profile store is empty.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(decrypted);
        }
    }

    internal void Save(SavedSettings settings)
    {
        Directory.CreateDirectory(AppFolder);
        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(settings);
        string temporaryPath = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            byte[] encrypted = ProtectedData.Protect(plaintext, null, DataProtectionScope.CurrentUser);
            File.WriteAllBytes(temporaryPath, encrypted);
            File.Move(temporaryPath, path, overwrite: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            File.Delete(temporaryPath);
        }
    }

    internal static string ReadMaterial(string profilePath, string reference)
    {
        string folder = Path.GetDirectoryName(profilePath)!;
        string dependency = Path.GetFullPath(reference, folder);
        if (!string.Equals(Path.GetDirectoryName(dependency), folder, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Place referenced certificates and keys next to the .ovpn file before importing.");
        var file = new FileInfo(dependency);
        if (!file.Exists || file.Length > 1_000_000)
            throw new InvalidDataException("A referenced certificate or key is missing or exceeds 1 MB.");

        return File.ReadAllText(dependency);
    }
}
