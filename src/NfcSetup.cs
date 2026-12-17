using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

class NfcSetup
{
    private const string BaseDir = @"C:\ProgramData\NfcLogin";
    private static readonly byte[] Entropy = Encoding.ASCII.GetBytes("NfcLoginEntropy_v1");

    static void Main()
    {
        WindowsIdentity id = WindowsIdentity.GetCurrent();
        WindowsPrincipal principal = new WindowsPrincipal(id);
        if (!principal.IsInRole(WindowsBuiltInRole.Administrator))
        {
            Console.WriteLine("ERROR: Jalankan NfcSetup.exe sebagai Administrator.");
            return;
        }

        string sid = id.User.Value;
        Console.WriteLine("Akun terdeteksi : " + id.Name);
        Console.WriteLine("User SID        : " + sid);
        Console.Write("Benar ini akun yang akan dibuka pakai kartu NFC? (Y/n): ");
        string ans = Console.ReadLine();
        if (!string.IsNullOrEmpty(ans) && ans.Trim().ToLowerInvariant() == "n")
        {
            Console.WriteLine("Dibatalkan. Jalankan PowerShell Admin dari akun target.");
            return;
        }

        Console.Write("Masukkan PASSWORD Akun Microsoft (BUKAN PIN): ");
        string pwd = ReadPassword();
        Console.WriteLine();

        if (string.IsNullOrEmpty(pwd))
        {
            Console.WriteLine("ERROR: Password tidak boleh kosong.");
            return;
        }

        Directory.CreateDirectory(BaseDir);
        string sidPath = Path.Combine(BaseDir, "sid.txt");
        string credPath = Path.Combine(BaseDir, "cred.dat");

        File.WriteAllText(sidPath, sid, Encoding.ASCII);

        byte[] plainBytes = Encoding.Unicode.GetBytes(pwd);
        byte[] encBytes = ProtectedData.Protect(plainBytes, Entropy, DataProtectionScope.LocalMachine);
        Array.Clear(plainBytes, 0, plainBytes.Length);
        File.WriteAllBytes(credPath, encBytes);

        RunIcacls("\"" + credPath + "\" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F");
        RunIcacls("\"" + sidPath + "\" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F");

        Console.WriteLine("SUKSES: SID dan password terenkripsi tersimpan dengan izin ketat (SYSTEM & Admin).");
    }

    static string ReadPassword()
    {
        StringBuilder sb = new StringBuilder();
        while (true)
        {
            ConsoleKeyInfo key = Console.ReadKey(true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace)
            {
                if (sb.Length > 0)
                {
                    sb.Length--;
                    Console.Write("\b \b");
                }
            }
            else if (!char.IsControl(key.KeyChar))
            {
                sb.Append(key.KeyChar);
                Console.Write("*");
            }
        }
        return sb.ToString();
    }

    static void RunIcacls(string args)
    {
        ProcessStartInfo psi = new ProcessStartInfo("icacls.exe", args);
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;
        using (Process p = Process.Start(psi))
        {
            p.WaitForExit();
        }
    }
}
