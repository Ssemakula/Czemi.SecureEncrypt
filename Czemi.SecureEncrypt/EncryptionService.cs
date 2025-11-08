using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Czemi.SecureEncrypt
{
    public class EncryptionService
    {
        private string EncryptionKey = "ThisIsASecretEncryptionKey"; // You should use a strong, secret key
        private string InitializationVector = "1234567890123456"; // 16 bytes IV default
        private readonly byte[] _salt;
        private static Aes _aes;
        private readonly int _saltLength;

        public EncryptionService(string passphrase, int saltLength)
        {
            _saltLength = saltLength;
            string _passphrase = passphrase;

            if (_saltLength < 1)
            {
                _saltLength = 16;
            }
            if (_passphrase.Trim().Length == 0)
                _passphrase = EncryptionKey;

            _salt = new byte[_saltLength];
            // Use RandomNumberGenerator.Create() instead of RNGCryptoServiceProvider (works in .NET Standard 2.0 and .NET 8+)
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(_salt);
            }

            var rfc2898 = new Rfc2898DeriveBytes(_passphrase, _salt, 10000); // You can adjust the number of iterations

            if (_aes == null)
            {
                _aes = Aes.Create();
                _aes.Key = rfc2898.GetBytes(_aes.KeySize / 8);
                using (var rng = RandomNumberGenerator.Create())
                {
                    rng.GetBytes(_aes.IV);
                }
            }
        }

        public static string Encrypt(string plainText)
        {
            byte[] plainTextBytes = Encoding.UTF8.GetBytes(plainText.Trim());
            using (MemoryStream memoryStream = new MemoryStream())
            using (ICryptoTransform encryptor = _aes.CreateEncryptor())
            {
                using (CryptoStream cryptoStream = new CryptoStream(memoryStream, encryptor, CryptoStreamMode.Write))
                {
                    cryptoStream.Write(plainTextBytes, 0, plainTextBytes.Length);
                }

                return Convert.ToBase64String(memoryStream.ToArray());
            }
        }

        public static string Decrypt(string encryptedString)
        {
            byte[] encryptedStringBytes = Convert.FromBase64String(encryptedString.Trim());
            using (MemoryStream memoryStream = new MemoryStream(encryptedStringBytes))
            using (ICryptoTransform decryptor = _aes.CreateDecryptor())
            {
                using (CryptoStream cryptoStream = new CryptoStream(memoryStream, decryptor, CryptoStreamMode.Read))
                {
                    byte[] plainTextBytes = new byte[memoryStream.Length];
                    int bytesRead = cryptoStream.Read(plainTextBytes, 0, plainTextBytes.Length);

                    return Encoding.UTF8.GetString(plainTextBytes, 0, bytesRead);
                }
            }
        }
    }
}