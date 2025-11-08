using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Czemi.SecureEncrypt
{
    public class SecureEncryptMe
    {
        public static string SecureEncrypt(string plainText, string encryptionKey = "ThisismySeedText")
        {
            using (Aes aesAlg = Aes.Create())
            {
                aesAlg.Key = Encoding.UTF8.GetBytes(encryptionKey);
                aesAlg.GenerateIV(); // Generate a random IV for each encryption

                ICryptoTransform encryptor = aesAlg.CreateEncryptor();

                using (MemoryStream msEncrypt = new MemoryStream())
                {
                    using (CryptoStream csEncrypt = new CryptoStream(msEncrypt, encryptor, CryptoStreamMode.Write))
                    {
                        using (StreamWriter swEncrypt = new StreamWriter(csEncrypt))
                        {
                            swEncrypt.Write(plainText);
                        }
                    }
                    // Combine IV and ciphertext for storage
                    byte[] iv = aesAlg.IV;
                    byte[] encryptedBytes = msEncrypt.ToArray();
                    byte[] result = new byte[iv.Length + encryptedBytes.Length];
                    Buffer.BlockCopy(iv, 0, result, 0, iv.Length);
                    Buffer.BlockCopy(encryptedBytes, 0, result, iv.Length, encryptedBytes.Length);

                    return Convert.ToBase64String(result);
                }
            }
        }

        public static string SecureDecrypt(string cipherText, string encryptionKey = "ThisismySeedText")
        {
            byte[] combined = Convert.FromBase64String(cipherText);

            using (Aes aesAlg = Aes.Create())
            {
                aesAlg.Key = Encoding.UTF8.GetBytes(encryptionKey);
                byte[] iv = new byte[aesAlg.BlockSize / 8];
                byte[] encryptedBytes = new byte[combined.Length - iv.Length];

                Buffer.BlockCopy(combined, 0, iv, 0, iv.Length);
                Buffer.BlockCopy(combined, iv.Length, encryptedBytes, 0, encryptedBytes.Length);

                aesAlg.IV = iv;

                ICryptoTransform decryptor = aesAlg.CreateDecryptor();

                using (MemoryStream msDecrypt = new MemoryStream(encryptedBytes))
                {
                    using (CryptoStream csDecrypt = new CryptoStream(msDecrypt, decryptor, CryptoStreamMode.Read))
                    {
                        using (StreamReader srDecrypt = new StreamReader(csDecrypt))
                        {
                            return srDecrypt.ReadToEnd();
                        }
                    }
                }
            }
        }

        public static string GetPassKey(byte b)
        {
            // 1. Cast the byte to a ulong.
            // This gives us the first 8 bits set (b) and the remaining 56 bits as 0.
            ulong result = b;

            // 2. Use a loop to OR the original byte into the next 7 positions (7 * 8 bits = 56 bits).
            for (int i = 1; i < 8; i++)
            {
                // Shift the original byte's value by a multiple of 8 bits (8, 16, 24, 32, etc.)
                // and combine it using the OR operator.
                result |= (ulong)b << (i * 8);
            }

            result = result ^ 0x84211248;  //Xors the result for fun

            return result.ToString("X16");
        }

        public static string GetPassKey(int b)
        {
            // 1. Cast the byte to a ulong.
            // This gives us the first 8 bits set (b) and the remaining 56 bits as 0.
            ulong result = (ulong)b;

            // 2. Use a loop to OR the original byte into the next 7 positions (7 * 8 bits = 56 bits).
            //for (int i = 1; i < 8; i++)
            {
                // Shift the original byte's value by a multiple of 8 bits (8, 16, 24, 32, etc.)
                // and combine it using the OR operator.
                result |= (ulong)b << 32;
            }

            result = result ^ 0x84211248;  //Xors the result for fun

            return result.ToString("X16");
        }

        public static string GetPassKey(long b)
        {
            // 1. Cast the byte to a ulong.
            // This gives us the first 8 bits set (b) and the remaining 56 bits as 0.
            ulong result = (ulong)b;

            // 2. Use a loop to OR the original byte into the next 7 positions (7 * 8 bits = 56 bits).
            //for (int i = 1; i < 8; i++)
            /*{
                // Shift the original byte's value by a multiple of 8 bits (8, 16, 24, 32, etc.)
                // and combine it using the OR operator.
                result |= (ulong)b << 32;
            }*/

            result = result ^ 0x84211248;  //Xors the result for fun

            return result.ToString("X16");
        }
    }
}