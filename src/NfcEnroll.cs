using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;

class NfcEnroll
{
    private const string UidFilePath = @"C:\ProgramData\NfcLogin\uids.txt";

    [StructLayout(LayoutKind.Sequential)]
    private struct SCARD_IO_REQUEST { public uint dwProtocol; public uint cbPciLength; }

    [DllImport("winscard.dll")] static extern int SCardEstablishContext(uint s, IntPtr r1, IntPtr r2, out IntPtr ctx);
    [DllImport("winscard.dll")] static extern int SCardReleaseContext(IntPtr ctx);
    [DllImport("winscard.dll", CharSet = CharSet.Unicode)] static extern int SCardListReaders(IntPtr ctx, string g, char[] r, ref uint len);
    [DllImport("winscard.dll", CharSet = CharSet.Unicode)] static extern int SCardConnect(IntPtr ctx, string r, uint share, uint proto, out IntPtr card, out uint active);
    [DllImport("winscard.dll")] static extern int SCardDisconnect(IntPtr card, uint disp);
    [DllImport("winscard.dll")] static extern int SCardTransmit(IntPtr card, IntPtr sendPci, byte[] send, int sendLen, IntPtr recvPci, byte[] recv, ref int recvLen);

    static void Main()
    {
        WindowsPrincipal principal = new WindowsPrincipal(WindowsIdentity.GetCurrent());
        if (!principal.IsInRole(WindowsBuiltInRole.Administrator))
        {
            Console.WriteLine("ERROR: Run NfcEnroll.exe as Administrator.");
            return;
        }

        Directory.CreateDirectory(Path.GetDirectoryName(UidFilePath));
        if (!File.Exists(UidFilePath))
        {
            File.WriteAllText(UidFilePath, "# One NFC card UID per line (XX:XX:XX:XX)\r\n");
        }

        Console.WriteLine("Tap your NFC card(s) on the laptop reader to enroll.");
        Console.WriteLine("Press any key when finished.\n");

        string lastUid = null;
        while (true)
        {
            if (Console.KeyAvailable)
            {
                Console.ReadKey(true);
                break;
            }

            string uid = TryReadUid();
            if (!string.IsNullOrEmpty(uid))
            {
                if (uid != lastUid)
                {
                    lastUid = uid;
                    HashSet<string> existing = LoadUids();
                    if (existing.Contains(uid))
                    {
                        Console.WriteLine("  [ALREADY ENROLLED] " + uid);
                    }
                    else
                    {
                        File.AppendAllText(UidFilePath, uid + Environment.NewLine);
                        Console.WriteLine("  [ENROLLED]         " + uid);
                    }
                }
            }
            else
            {
                lastUid = null;
            }
            Thread.Sleep(250);
        }

        Console.WriteLine("\nDone. Active UIDs in " + UidFilePath + ":");
        foreach (string line in File.ReadAllLines(UidFilePath))
        {
            string t = line.Trim();
            if (t.Length > 0 && !t.StartsWith("#")) Console.WriteLine(" - " + t);
        }
    }

    static HashSet<string> LoadUids()
    {
        HashSet<string> set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(UidFilePath)) return set;
        foreach (string line in File.ReadAllLines(UidFilePath))
        {
            string t = line.Trim();
            if (t.Length == 0 || t.StartsWith("#")) continue;
            set.Add(t.Replace("-", ":").ToUpperInvariant());
        }
        return set;
    }

    static string TryReadUid()
    {
        IntPtr ctx;
        if (SCardEstablishContext(0, IntPtr.Zero, IntPtr.Zero, out ctx) != 0) return null;
        try
        {
            uint len = 0;
            if (SCardListReaders(ctx, null, null, ref len) != 0 || len <= 1) return null;
            char[] buf = new char[len];
            if (SCardListReaders(ctx, null, buf, ref len) != 0) return null;

            string[] readers = new string(buf, 0, (int)len).TrimEnd('\0').Split('\0');
            string target = readers[0];
            foreach (string r in readers)
            {
                if (r.IndexOf("IFD", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    r.IndexOf("NFC", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    target = r;
                    break;
                }
            }

            IntPtr card;
            uint proto;
            if (SCardConnect(ctx, target, 2, 3, out card, out proto) != 0) return null;
            try
            {
                SCARD_IO_REQUEST req = new SCARD_IO_REQUEST { dwProtocol = proto, cbPciLength = (uint)Marshal.SizeOf(typeof(SCARD_IO_REQUEST)) };
                IntPtr pci = Marshal.AllocHGlobal((int)req.cbPciLength);
                try
                {
                    Marshal.StructureToPtr(req, pci, false);
                    byte[] cmd = new byte[] { 0xFF, 0xCA, 0x00, 0x00, 0x00 };
                    byte[] recv = new byte[64];
                    int rLen = recv.Length;
                    if (SCardTransmit(card, pci, cmd, cmd.Length, IntPtr.Zero, recv, ref rLen) == 0 &&
                        rLen >= 2 && recv[rLen - 2] == 0x90 && recv[rLen - 1] == 0x00)
                    {
                        byte[] uid = new byte[rLen - 2];
                        Array.Copy(recv, uid, uid.Length);
                        return BitConverter.ToString(uid).Replace("-", ":").ToUpperInvariant();
                    }
                }
                finally { Marshal.FreeHGlobal(pci); }
            }
            finally { SCardDisconnect(card, 0); }
        }
        finally { SCardReleaseContext(ctx); }
        return null;
    }
}
