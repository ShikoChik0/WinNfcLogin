using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace NfcLocker
{
    static class Program
    {
        private const string ConfigDir = @"C:\ProgramData\NfcLogin";
        private const string UidFilePath = @"C:\ProgramData\NfcLogin\uids.txt";

        private const uint SCARD_SCOPE_USER = 0;
        private const uint SCARD_SHARE_SHARED = 2;
        private const uint SCARD_PROTOCOL_ANY = 3;
        private const uint SCARD_LEAVE_CARD = 0;
        private const uint SCARD_STATE_UNAWARE = 0x00000000;
        private const uint SCARD_STATE_PRESENT = 0x00000020;

        private const int SCARD_S_SUCCESS = 0;
        private const int SCARD_E_TIMEOUT = unchecked((int)0x8010000A);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct SCARD_READERSTATE
        {
            public string szReader;
            public IntPtr pvUserData;
            public uint dwCurrentState;
            public uint dwEventState;
            public uint cbAtr;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 36)]
            public byte[] rgbAtr;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SCARD_IO_REQUEST
        {
            public uint dwProtocol;
            public uint cbPciLength;
        }

        [DllImport("winscard.dll")]
        private static extern int SCardEstablishContext(uint dwScope, IntPtr pvReserved1, IntPtr pvReserved2, out IntPtr phContext);

        [DllImport("winscard.dll")]
        private static extern int SCardReleaseContext(IntPtr hContext);

        [DllImport("winscard.dll")]
        private static extern int SCardCancel(IntPtr hContext);

        [DllImport("winscard.dll", CharSet = CharSet.Unicode)]
        private static extern int SCardListReaders(IntPtr hContext, string mszGroups, char[] mszReaders, ref uint pcchReaders);

        [DllImport("winscard.dll", CharSet = CharSet.Unicode)]
        private static extern int SCardGetStatusChange(IntPtr hContext, uint dwTimeout, [In, Out] SCARD_READERSTATE[] rgReaderStates, uint cReaders);

        [DllImport("winscard.dll", CharSet = CharSet.Unicode)]
        private static extern int SCardConnect(IntPtr hContext, string szReader, uint dwShareMode, uint dwPreferredProtocols, out IntPtr phCard, out uint pdwActiveProtocol);

        [DllImport("winscard.dll")]
        private static extern int SCardDisconnect(IntPtr hCard, uint dwDisposition);

        [DllImport("winscard.dll")]
        private static extern int SCardTransmit(IntPtr hCard, IntPtr pioSendPci, byte[] pbSendBuffer, int cbSendLength, IntPtr pioRecvPci, byte[] pbRecvBuffer, ref int pcbRecvLength);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool LockWorkStation();

        private static readonly object CtxLock = new object();
        private static IntPtr _activeCtx = IntPtr.Zero;
        private static readonly ManualResetEvent WakeEvent = new ManualResetEvent(true);

        private static volatile bool _stopRequested = false;
        private static volatile bool _pausedBySystem = false;
        private static volatile bool _pausedByUser = false;
        private static long _ignoreUntilTicks = 0;
        private static volatile string _lastSeenUid = "(none yet)";
        private static volatile string _activeReader = "(searching...)";

        [STAThread]
        static void Main()
        {
            bool createdNew;
            using (Mutex mutex = new Mutex(true, @"Local\NfcLocker_SingleInstance", out createdNew))
            {
                if (!createdNew)
                {
                    return;
                }

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);

                SystemEvents.SessionSwitch += OnSessionSwitch;
                SystemEvents.PowerModeChanged += OnPowerModeChanged;

                NotifyIcon tray = new NotifyIcon();
                tray.Icon = SystemIcons.Shield;
                tray.Text = "NfcLocker Active";
                tray.Visible = true;

                ContextMenuStrip menu = new ContextMenuStrip();
                ToolStripMenuItem statusItem = new ToolStripMenuItem("Reader: (searching...)");
                statusItem.Enabled = false;

                ToolStripMenuItem lastUidItem = new ToolStripMenuItem("Last UID: (none yet)");
                lastUidItem.Click += delegate
                {
                    string uid = _lastSeenUid;
                    if (!string.IsNullOrEmpty(uid) && uid.IndexOf(':') >= 0)
                    {
                        try { Clipboard.SetText(uid); } catch { }
                    }
                };

                ToolStripMenuItem pauseItem = new ToolStripMenuItem("Pause Tap-to-Lock");
                pauseItem.CheckOnClick = true;
                pauseItem.Click += delegate
                {
                    _pausedByUser = pauseItem.Checked;
                    tray.Text = _pausedByUser ? "NfcLocker (Paused)" : "NfcLocker Active";
                };

                ToolStripMenuItem exitItem = new ToolStripMenuItem("Exit");
                exitItem.Click += delegate
                {
                    _stopRequested = true;
                    WakeEvent.Set();
                    CancelActiveContext();
                    tray.Visible = false;
                    Application.Exit();
                };

                menu.Items.Add(statusItem);
                menu.Items.Add(lastUidItem);
                menu.Items.Add(new ToolStripSeparator());
                menu.Items.Add(pauseItem);
                menu.Items.Add(exitItem);

                menu.Opening += delegate
                {
                    statusItem.Text = "Reader: " + _activeReader;
                    lastUidItem.Text = "Last UID: " + _lastSeenUid + " (Click to copy)";
                };

                tray.ContextMenuStrip = menu;

                Thread worker = new Thread(MonitorLoop);
                worker.IsBackground = true;
                worker.Start();

                try
                {
                    Application.Run();
                }
                finally
                {
                    _stopRequested = true;
                    WakeEvent.Set();
                    CancelActiveContext();
                    SystemEvents.SessionSwitch -= OnSessionSwitch;
                    SystemEvents.PowerModeChanged -= OnPowerModeChanged;
                    tray.Visible = false;
                    tray.Dispose();
                    worker.Join(1500);
                }
            }
        }

        private static void OnSessionSwitch(object sender, SessionSwitchEventArgs e)
        {
            if (e.Reason == SessionSwitchReason.SessionLock ||
                e.Reason == SessionSwitchReason.ConsoleDisconnect)
            {
                _pausedBySystem = true;
                WakeEvent.Reset();
                CancelActiveContext();
            }
            else if (e.Reason == SessionSwitchReason.SessionUnlock ||
                     e.Reason == SessionSwitchReason.ConsoleConnect)
            {
                Interlocked.Exchange(ref _ignoreUntilTicks, DateTime.UtcNow.AddSeconds(5).Ticks);
                _pausedBySystem = false;
                WakeEvent.Set();
            }
        }

        private static void OnPowerModeChanged(object sender, PowerModeChangedEventArgs e)
        {
            if (e.Mode == PowerModes.Suspend)
            {
                _pausedBySystem = true;
                WakeEvent.Reset();
                CancelActiveContext();
            }
            else if (e.Mode == PowerModes.Resume)
            {
                Interlocked.Exchange(ref _ignoreUntilTicks, DateTime.UtcNow.AddSeconds(5).Ticks);
                _pausedBySystem = false;
                WakeEvent.Set();
            }
        }

        private static void CancelActiveContext()
        {
            lock (CtxLock)
            {
                if (_activeCtx != IntPtr.Zero)
                {
                    SCardCancel(_activeCtx);
                }
            }
        }

        private static void MonitorLoop()
        {
            while (!_stopRequested)
            {
                if (_pausedBySystem)
                {
                    WakeEvent.WaitOne(500);
                    continue;
                }

                IntPtr ctx;
                int ret = SCardEstablishContext(SCARD_SCOPE_USER, IntPtr.Zero, IntPtr.Zero, out ctx);
                if (ret != SCARD_S_SUCCESS)
                {
                    _activeReader = "(waiting for SCardSvr...)";
                    Thread.Sleep(2000);
                    continue;
                }

                lock (CtxLock)
                {
                    _activeCtx = ctx;
                }

                try
                {
                    string reader = FindNfcReader(ctx);
                    if (string.IsNullOrEmpty(reader))
                    {
                        _activeReader = "(no reader found)";
                        Thread.Sleep(2000);
                        continue;
                    }

                    _activeReader = reader;

                    SCARD_READERSTATE[] states = new SCARD_READERSTATE[1];
                    states[0].szReader = reader;
                    states[0].dwCurrentState = SCARD_STATE_UNAWARE;
                    states[0].rgbAtr = new byte[36];

                    ret = SCardGetStatusChange(ctx, 0, states, 1);
                    if (ret != SCARD_S_SUCCESS)
                    {
                        Thread.Sleep(1500);
                        continue;
                    }

                    states[0].dwCurrentState = states[0].dwEventState;
                    bool wasPresent = (states[0].dwEventState & SCARD_STATE_PRESENT) != 0;

                    while (!_stopRequested && !_pausedBySystem)
                    {
                        ret = SCardGetStatusChange(ctx, 1000, states, 1);
                        if (ret == SCARD_E_TIMEOUT)
                        {
                            continue;
                        }
                        if (ret != SCARD_S_SUCCESS)
                        {
                            break;
                        }

                        bool isPresent = (states[0].dwEventState & SCARD_STATE_PRESENT) != 0;
                        states[0].dwCurrentState = states[0].dwEventState;

                        if (isPresent && !wasPresent)
                        {
                            string uid = ReadUidWithRetry(ctx, reader);
                            if (!string.IsNullOrEmpty(uid))
                            {
                                _lastSeenUid = uid;
                                long nowTicks = DateTime.UtcNow.Ticks;
                                long ignoreUntil = Interlocked.Read(ref _ignoreUntilTicks);

                                if (!_pausedByUser && !_pausedBySystem && nowTicks >= ignoreUntil)
                                {
                                    HashSet<string> allowed = LoadAllowedUids();
                                    if (allowed.Contains(uid))
                                    {
                                        Interlocked.Exchange(ref _ignoreUntilTicks, DateTime.UtcNow.AddSeconds(5).Ticks);
                                        LockWorkStation();
                                    }
                                }
                            }
                        }

                        wasPresent = isPresent;
                    }
                }
                finally
                {
                    lock (CtxLock)
                    {
                        _activeCtx = IntPtr.Zero;
                    }
                    SCardReleaseContext(ctx);
                }

                if (!_stopRequested && !_pausedBySystem)
                {
                    Thread.Sleep(1000);
                }
            }
        }

        private static string FindNfcReader(IntPtr ctx)
        {
            uint len = 0;
            int ret = SCardListReaders(ctx, null, null, ref len);
            if (ret != SCARD_S_SUCCESS || len <= 1)
            {
                return null;
            }

            char[] buf = new char[len];
            ret = SCardListReaders(ctx, null, buf, ref len);
            if (ret != SCARD_S_SUCCESS)
            {
                return null;
            }

            string raw = new string(buf, 0, (int)len).TrimEnd('\0');
            if (string.IsNullOrEmpty(raw))
            {
                return null;
            }

            string[] readers = raw.Split('\0');
            for (int i = 0; i < readers.Length; i++)
            {
                string r = readers[i];
                if (r.IndexOf("IFD", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    r.IndexOf("NFC", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    return r;
                }
            }
            return readers[0];
        }

        private static string ReadUidWithRetry(IntPtr ctx, string reader)
        {
            for (int attempt = 0; attempt < 2; attempt++)
            {
                Thread.Sleep(attempt == 0 ? 80 : 120);
                string uid = ReadUidOnce(ctx, reader);
                if (!string.IsNullOrEmpty(uid))
                {
                    return uid;
                }
            }
            return null;
        }

        private static string ReadUidOnce(IntPtr ctx, string reader)
        {
            IntPtr card;
            uint proto;
            int ret = SCardConnect(ctx, reader, SCARD_SHARE_SHARED, SCARD_PROTOCOL_ANY, out card, out proto);
            if (ret != SCARD_S_SUCCESS)
            {
                return null;
            }

            try
            {
                SCARD_IO_REQUEST req = new SCARD_IO_REQUEST();
                req.dwProtocol = proto;
                req.cbPciLength = (uint)Marshal.SizeOf(typeof(SCARD_IO_REQUEST));

                IntPtr pciPtr = Marshal.AllocHGlobal((int)req.cbPciLength);
                try
                {
                    Marshal.StructureToPtr(req, pciPtr, false);
                    byte[] cmd = new byte[] { 0xFF, 0xCA, 0x00, 0x00, 0x00 };
                    byte[] recv = new byte[64];
                    int recvLen = recv.Length;

                    ret = SCardTransmit(card, pciPtr, cmd, cmd.Length, IntPtr.Zero, recv, ref recvLen);
                    if (ret == SCARD_S_SUCCESS && recvLen >= 2)
                    {
                        byte sw1 = recv[recvLen - 2];
                        byte sw2 = recv[recvLen - 1];
                        if (sw1 == 0x90 && sw2 == 0x00)
                        {
                            byte[] uid = new byte[recvLen - 2];
                            Array.Copy(recv, uid, uid.Length);
                            return BitConverter.ToString(uid).Replace("-", ":").ToUpperInvariant();
                        }
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(pciPtr);
                }
            }
            finally
            {
                SCardDisconnect(card, SCARD_LEAVE_CARD);
            }

            return null;
        }

        private static HashSet<string> LoadAllowedUids()
        {
            HashSet<string> result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (!File.Exists(UidFilePath))
            {
                return result;
            }

            try
            {
                string[] lines = File.ReadAllLines(UidFilePath);
                for (int i = 0; i < lines.Length; i++)
                {
                    string line = lines[i].Trim();
                    if (line.Length == 0 || line.StartsWith("#"))
                    {
                        continue;
                    }
                    result.Add(line.Replace("-", ":").ToUpperInvariant());
                }
            }
            catch
            {
            }

            return result;
        }
    }
}

