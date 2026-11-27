using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;

namespace OpenXray.Core;

internal static class PrivateKeyUnlocker
{
    private const string FailureMessage = "The private-key passphrase could not unlock this profile. Check it and try again.";

    internal static bool IsEncrypted(string pem) =>
        Regex.IsMatch(pem, @"^-----BEGIN ENCRYPTED PRIVATE KEY-----\r?$", RegexOptions.Multiline) ||
        Regex.IsMatch(pem, @"^Proc-Type:[ \t]*4,[ \t]*ENCRYPTED[ \t]*\r?$", RegexOptions.Multiline | RegexOptions.IgnoreCase);

    internal static string Unlock(string pem, string passphrase)
    {
        char[] password = passphrase.ToCharArray();
        try
        {
            using var text = new StringReader(pem);
            var reader = new PemReader(text, new PasswordFinder(password));
            AsymmetricKeyParameter privateKey = reader.ReadObject() switch
            {
                AsymmetricCipherKeyPair pair => pair.Private,
                AsymmetricKeyParameter { IsPrivate: true } key => key,
                _ => throw new CryptographicException(FailureMessage)
            };
            byte[] encoded = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey).GetEncoded();
            try
            {
                return PemEncoding.WriteString("PRIVATE KEY", encoded);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(encoded);
            }
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or CryptoException)
        {
            throw new CryptographicException(FailureMessage);
        }
        finally
        {
            Array.Clear(password);
        }
    }

    private sealed class PasswordFinder(char[] password) : IPasswordFinder
    {
        public char[] GetPassword() => password;
    }
}
