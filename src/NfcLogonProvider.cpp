#define UNICODE
#define _UNICODE

#include <windows.h>
#include <initguid.h>
#include <propkey.h>
#include <credentialprovider.h>
#include <wincred.h>
#include <ntsecapi.h>
#include <winscard.h>
#include <wincrypt.h>
#include <shlwapi.h>
#include <strsafe.h>
#include <uiautomation.h>

#include <new>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <cmath>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif

// {E4A8F1C2-7B39-4D5A-9C1E-8F2B6A4D3E10}
static const GUID CLSID_NfcLogonProvider =
{ 0xe4a8f1c2, 0x7b39, 0x4d5a, { 0x9c, 0x1e, 0x8f, 0x2b, 0x6a, 0x4d, 0x3e, 0x10 } };

// {2D837775-F6CD-464E-A745-482FD0B47493}
static const GUID CPFG_CREDENTIAL_PROVIDER_LOGO =
{ 0x2d837775, 0xf6cd, 0x464e, { 0xa7, 0x45, 0x48, 0x2f, 0xd0, 0xb4, 0x74, 0x93 } };

// {286BBFF3-BAD4-438F-B007-79B7267C3D48}
static const GUID CPFG_CREDENTIAL_PROVIDER_LABEL =
{ 0x286bbff3, 0xbad4, 0x438f, { 0xb0, 0x07, 0x79, 0xb7, 0x26, 0x7c, 0x3d, 0x48 } };

static const char* kUidsPath = "C:\\ProgramData\\NfcLogin\\uids.txt";
static const char* kSidPath  = "C:\\ProgramData\\NfcLogin\\sid.txt";
static const char* kCredPath = "C:\\ProgramData\\NfcLogin\\cred.dat";
static const char* kLogPath  = "C:\\ProgramData\\NfcLogin\\logon.log";
static const wchar_t* kUiIniPath = L"C:\\ProgramData\\NfcLogin\\ui.ini";
static const wchar_t* kOverlayClass = L"NfcLogonOverlayWndClass_v1";
static const char  kEntropy[] = "NfcLoginEntropy_v1";

static const wchar_t* kDefaultPrompt = L"To sign in, tap your NFC card on the reader.";
static const wchar_t* kSigningPrompt = L"Signing in...";
static const wchar_t* kErrorPrompt   = L"That NFC card isn't recognized. Try again.";
static const wchar_t* kSpacerText    = L"\u00A0\r\n\u00A0";

static HINSTANCE g_hInst = nullptr;
static LONG g_cDllRef = 0;

static void DllAddRef() { InterlockedIncrement(&g_cDllRef); }
static void DllRelease() { InterlockedDecrement(&g_cDllRef); }

enum OverlayVisualState
{
    OV_STATE_SCAN = 0,
    OV_STATE_SUCCESS = 1,
    OV_STATE_ERROR = 2
};

struct UiConfig
{
    int yPercent;
    int yOffsetPx;
    int scalePercent;
    BYTE logoBgR;
    BYTE logoBgG;
    BYTE logoBgB;
};

static double Clamp01(double v)
{
    if (v < 0.0) return 0.0;
    if (v > 1.0) return 1.0;
    return v;
}

static double EaseOutCubic(double t)
{
    t = Clamp01(t);
    double u = 1.0 - t;
    return 1.0 - u * u * u;
}

static double SmoothStep(double edge0, double edge1, double x)
{
    double t = Clamp01((x - edge0) / (edge1 - edge0));
    return t * t * (3.0 - 2.0 * t);
}

static UiConfig LoadUiConfig()
{
    UiConfig cfg = { 51, 0, 100, 46, 46, 50 };
    cfg.yPercent = (int)GetPrivateProfileIntW(L"Overlay", L"YPercent", 51, kUiIniPath);
    cfg.yOffsetPx = (int)GetPrivateProfileIntW(L"Overlay", L"YOffsetPx", 0, kUiIniPath);
    cfg.scalePercent = (int)GetPrivateProfileIntW(L"Overlay", L"ScalePercent", 100, kUiIniPath);

    if (cfg.yPercent < 15) cfg.yPercent = 15;
    if (cfg.yPercent > 85) cfg.yPercent = 85;
    if (cfg.scalePercent < 50) cfg.scalePercent = 50;
    if (cfg.scalePercent > 200) cfg.scalePercent = 200;

    wchar_t hexBuf[32] = {};
    if (GetPrivateProfileStringW(L"Overlay", L"LogoBgHex", L"2E2E32", hexBuf, 32, kUiIniPath) >= 6)
    {
        const wchar_t* p = (hexBuf[0] == L'#') ? (hexBuf + 1) : hexBuf;
        unsigned long val = wcstoul(p, nullptr, 16);
        cfg.logoBgR = (BYTE)((val >> 16) & 0xFF);
        cfg.logoBgG = (BYTE)((val >> 8) & 0xFF);
        cfg.logoBgB = (BYTE)(val & 0xFF);
    }
    return cfg;
}

static void WriteLog(const char* msg)
{
    SYSTEMTIME st;
    GetLocalTime(&st);
    std::ofstream f(kLogPath, std::ios::app);
    if (!f.is_open()) return;
    f << std::setfill('0')
      << std::setw(4) << st.wYear << "-" << std::setw(2) << st.wMonth << "-" << std::setw(2) << st.wDay << " "
      << std::setw(2) << st.wHour << ":" << std::setw(2) << st.wMinute << ":" << std::setw(2) << st.wSecond << " | "
      << msg << "\n";
}

static std::string TrimAscii(const std::string& s)
{
    size_t start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
}

static std::wstring ReadTargetSid()
{
    std::ifstream f(kSidPath);
    if (!f.is_open()) return L"";
    std::string line;
    std::getline(f, line);
    line = TrimAscii(line);
    if (line.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, line.c_str(), -1, nullptr, 0);
    if (n <= 1) return L"";
    std::wstring w(n - 1, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, line.c_str(), -1, &w[0], n);
    return w;
}

static bool IsUidAllowed(const std::string& uid)
{
    std::ifstream f(kUidsPath);
    if (!f.is_open()) return false;
    std::string target = uid;
    std::transform(target.begin(), target.end(), target.begin(), ::toupper);

    std::string line;
    while (std::getline(f, line))
    {
        line = TrimAscii(line);
        if (line.empty() || line[0] == '#') continue;
        std::replace(line.begin(), line.end(), '-', ':');
        std::transform(line.begin(), line.end(), line.begin(), ::toupper);
        if (line == target) return true;
    }
    return false;
}

static bool DecryptPass(std::vector<wchar_t>& outPass)
{
    outPass.clear();
    std::ifstream f(kCredPath, std::ios::binary);
    if (!f.is_open()) return false;

    std::vector<BYTE> enc((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    if (enc.empty()) return false;

    DATA_BLOB inBlob  = { (DWORD)enc.size(), enc.data() };
    DATA_BLOB entBlob = { (DWORD)(sizeof(kEntropy) - 1), (BYTE*)kEntropy };
    DATA_BLOB outBlob = { 0, nullptr };

    if (!CryptUnprotectData(&inBlob, nullptr, &entBlob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob))
    {
        return false;
    }

    size_t wcharCount = outBlob.cbData / sizeof(wchar_t);
    outPass.resize(wcharCount + 1, L'\0');
    if (wcharCount > 0)
    {
        memcpy(outPass.data(), outBlob.pbData, wcharCount * sizeof(wchar_t));
    }

    SecureZeroMemory(outBlob.pbData, outBlob.cbData);
    LocalFree(outBlob.pbData);
    return wcharCount > 0;
}

static HRESULT GetNegotiatePkg(ULONG* pulAuthPackage)
{
    HANDLE hLsa = nullptr;
    NTSTATUS status = LsaConnectUntrusted(&hLsa);
    if (status != STATUS_SUCCESS) return HRESULT_FROM_NT(status);

    char pkgName[] = "Negotiate";
    LSA_STRING lsaName;
    lsaName.Buffer = pkgName;
    lsaName.Length = (USHORT)strlen(pkgName);
    lsaName.MaximumLength = lsaName.Length + 1;

    status = LsaLookupAuthenticationPackage(hLsa, &lsaName, pulAuthPackage);
    LsaDeregisterLogonProcess(hLsa);
    return (status == STATUS_SUCCESS) ? S_OK : HRESULT_FROM_NT(status);
}

static std::wstring FindNfcReader(SCARDCONTEXT ctx)
{
    DWORD len = 0;
    LONG ret = SCardListReadersW(ctx, nullptr, nullptr, &len);
    if (ret != SCARD_S_SUCCESS || len <= 1) return L"";

    std::vector<wchar_t> buf(len);
    ret = SCardListReadersW(ctx, nullptr, buf.data(), &len);
    if (ret != SCARD_S_SUCCESS) return L"";

    std::wstring first;
    const wchar_t* p = buf.data();
    while (*p != L'\0')
    {
        std::wstring r(p);
        if (first.empty()) first = r;
        if (StrStrIW(r.c_str(), L"IFD") != nullptr || StrStrIW(r.c_str(), L"NFC") != nullptr)
        {
            return r;
        }
        p += r.size() + 1;
    }
    return first;
}

static std::string ReadUidOnce(SCARDCONTEXT ctx, const std::wstring& reader)
{
    SCARDHANDLE hCard = 0;
    DWORD proto = 0;
    LONG ret = SCardConnectW(ctx, reader.c_str(), SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1, &hCard, &proto);
    if (ret != SCARD_S_SUCCESS) return "";

    std::string uidStr;
    SCARD_IO_REQUEST req = { proto, sizeof(SCARD_IO_REQUEST) };
    BYTE cmd[] = { 0xFF, 0xCA, 0x00, 0x00, 0x00 };
    BYTE recv[64] = {};
    DWORD recvLen = sizeof(recv);

    ret = SCardTransmit(hCard, &req, cmd, sizeof(cmd), nullptr, recv, &recvLen);
    if (ret == SCARD_S_SUCCESS && recvLen >= 2 && recv[recvLen - 2] == 0x90 && recv[recvLen - 1] == 0x00)
    {
        std::ostringstream oss;
        oss << std::uppercase << std::hex << std::setfill('0');
        for (DWORD i = 0; i < recvLen - 2; ++i)
        {
            if (i > 0) oss << ":";
            oss << std::setw(2) << (int)recv[i];
        }
        uidStr = oss.str();
    }

    SCardDisconnect(hCard, SCARD_LEAVE_CARD);
    return uidStr;
}

static double SdRoundBox(double px, double py, double cx, double cy, double hx, double hy, double r)
{
    double qx = std::fabs(px - cx) - (hx - r);
    double qy = std::fabs(py - cy) - (hy - r);
    double ox = (qx > 0.0) ? qx : 0.0;
    double oy = (qy > 0.0) ? qy : 0.0;
    double inside = (qx > qy) ? qx : qy;
    if (inside > 0.0) inside = 0.0;
    return std::hypot(ox, oy) + inside - r;
}

static double SdSegment(double px, double py, double ax, double ay, double bx, double by)
{
    double pax = px - ax, pay = py - ay;
    double bax = bx - ax, bay = by - ay;
    double denom = bax * bax + bay * bay;
    double h = (denom > 1e-9) ? (pax * bax + pay * bay) / denom : 0.0;
    h = Clamp01(h);
    return std::hypot(pax - bax * h, pay - bay * h);
}

static double SdArc(double px, double py, double cx, double cy, double radius, double maxAngRad)
{
    double dx = px - cx;
    double dy = py - cy;
    double ang = std::atan2(dy, dx);
    if (ang > maxAngRad) ang = maxAngRad;
    if (ang < -maxAngRad) ang = -maxAngRad;
    return std::hypot(dx - radius * std::cos(ang), dy - radius * std::sin(ang));
}

static HBITMAP CreateNfcIconBitmap()
{
    UiConfig cfg = LoadUiConfig();
    const int W = 128;
    const int H = 128;
    BITMAPINFO bmi = {};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = W;
    bmi.bmiHeader.biHeight = -H;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void* bits = nullptr;
    HBITMAP hbmp = CreateDIBSection(nullptr, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!hbmp || !bits) return nullptr;

    DWORD* px = static_cast<DWORD*>(bits);
    const double kMaxAng = 38.0 * 3.14159265358979323846 / 180.0;
    const double bgR = cfg.logoBgR;
    const double bgG = cfg.logoBgG;
    const double bgB = cfg.logoBgB;

    for (int y = 0; y < H; ++y)
    {
        double py = y + 0.5;
        for (int x = 0; x < W; ++x)
        {
            double px_c = x + 0.5;
            double alpha = 0.0;

            {
                double sd = SdRoundBox(px_c, py, 50.0, 64.0, 20.0, 14.0, 4.2);
                double a = Clamp01(0.5 + (2.0 - std::fabs(sd)) / 1.2);
                if (a > alpha) alpha = a;
            }
            {
                double sd = SdRoundBox(px_c, py, 41.0, 64.0, 4.4, 3.4, 1.2);
                double a = Clamp01(0.5 + (1.5 - std::fabs(sd)) / 1.2);
                if (a > alpha) alpha = a;
            }
            {
                const double radii[3] = { 11.5, 20.0, 28.5 };
                for (int i = 0; i < 3; ++i)
                {
                    double d = SdArc(px_c, py, 69.0, 64.0, radii[i], kMaxAng);
                    double a = Clamp01(0.5 + (2.0 - d) / 1.2);
                    if (a > alpha) alpha = a;
                }
            }

            BYTE r = static_cast<BYTE>(bgR + (255.0 - bgR) * alpha + 0.5);
            BYTE g = static_cast<BYTE>(bgG + (255.0 - bgG) * alpha + 0.5);
            BYTE b = static_cast<BYTE>(bgB + (255.0 - bgB) * alpha + 0.5);

            px[y * W + x] = (0xFFu << 24)
                          | (static_cast<DWORD>(r) << 16)
                          | (static_cast<DWORD>(g) << 8)
                          | static_cast<DWORD>(b);
        }
    }
    return hbmp;
}

static bool IsLockCurtainForeground()
{
    HWND hFg = GetForegroundWindow();
    if (!hFg) return false;
    DWORD pid = 0;
    GetWindowThreadProcessId(hFg, &pid);
    if (pid == 0 || pid == GetCurrentProcessId()) return false;

    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) return false;

    wchar_t path[MAX_PATH] = {};
    DWORD len = MAX_PATH;
    bool isLockApp = false;
    if (QueryFullProcessImageNameW(hProc, 0, path, &len))
    {
        if (StrStrIW(path, L"LockApp.exe") != nullptr)
        {
            isLockApp = true;
        }
    }
    CloseHandle(hProc);
    return isLockApp;
}

static UINT GetEffectiveDpi(HWND hwnd)
{
    typedef UINT(WINAPI* PFN_GetDpiForWindow)(HWND);
    HMODULE hUser = GetModuleHandleW(L"user32.dll");
    if (hUser && hwnd)
    {
        auto pfn = reinterpret_cast<PFN_GetDpiForWindow>(GetProcAddress(hUser, "GetDpiForWindow"));
        if (pfn)
        {
            UINT d = pfn(hwnd);
            if (d >= 72 && d <= 480) return d;
        }
    }
    HDC hdc = GetDC(nullptr);
    UINT dpi = hdc ? (UINT)GetDeviceCaps(hdc, LOGPIXELSX) : 96;
    if (hdc) ReleaseDC(nullptr, hdc);
    return (dpi >= 72) ? dpi : 96;
}

// ---------------- UI Automation Dynamic Anchor Tracker ----------------

struct AnchorTrackCtx
{
    HWND hwndOwner;
    double dipScale;
    volatile LONG* pStop;
    volatile LONG* pHasAnchor;
    volatile LONG* pAnchorCenterY;
};

struct OwnWinEnumCtx
{
    DWORD pid;
    std::vector<HWND> list;
};

static BOOL CALLBACK EnumOwnLogonWinProc(HWND hwnd, LPARAM lp)
{
    auto* ctx = reinterpret_cast<OwnWinEnumCtx*>(lp);
    if (!IsWindowVisible(hwnd)) return TRUE;
    DWORD wpid = 0;
    GetWindowThreadProcessId(hwnd, &wpid);
    if (wpid != ctx->pid) return TRUE;
    wchar_t cls[64] = {};
    if (GetClassNameW(hwnd, cls, 64) > 0 && wcscmp(cls, kOverlayClass) == 0)
    {
        return TRUE;
    }
    ctx->list.push_back(hwnd);
    return TRUE;
}

static IUIAutomationCondition* MakeNameCond(IUIAutomation* pUia, LPCWSTR name)
{
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_BSTR;
    v.bstrVal = SysAllocString(name);
    IUIAutomationCondition* pCond = nullptr;
    if (v.bstrVal)
    {
        pUia->CreatePropertyCondition(UIA_NamePropertyId, v, &pCond);
    }
    VariantClear(&v);
    return pCond;
}

static bool QueryElementRect(IUIAutomationElement* pRoot, IUIAutomationCondition* pCond, RECT& outRc)
{
    if (!pRoot || !pCond) return false;
    IUIAutomationElement* pEl = nullptr;
    if (FAILED(pRoot->FindFirst(TreeScope_Descendants, pCond, &pEl)) || !pEl)
    {
        return false;
    }
    RECT rc = {};
    HRESULT hr = pEl->get_CurrentBoundingRectangle(&rc);
    pEl->Release();
    if (SUCCEEDED(hr) && rc.bottom > rc.top && rc.top > 0 && rc.bottom < 10000)
    {
        outRc = rc;
        return true;
    }
    return false;
}

static DWORD WINAPI AnchorTrackerProc(LPVOID param)
{
    auto* ctx = static_cast<AnchorTrackCtx*>(param);
    HRESULT hrCom = CoInitializeEx(nullptr, COINIT_MULTITHREADED);

    IUIAutomation* pUia = nullptr;
    HRESULT hrUia = CoCreateInstance(CLSID_CUIAutomation, nullptr, CLSCTX_INPROC_SERVER, IID_IUIAutomation, (void**)&pUia);

    if (SUCCEEDED(hrUia) && pUia)
    {
        IUIAutomationCondition* pSpacerCond = MakeNameCond(pUia, kSpacerText);
        IUIAutomationCondition* pC1 = MakeNameCond(pUia, kDefaultPrompt);
        IUIAutomationCondition* pC2 = MakeNameCond(pUia, kSigningPrompt);
        IUIAutomationCondition* pC3 = MakeNameCond(pUia, kErrorPrompt);

        IUIAutomationCondition* pC12 = nullptr;
        IUIAutomationCondition* pPromptCond = nullptr;
        if (pC1 && pC2) pUia->CreateOrCondition(pC1, pC2, &pC12);
        if (pC12 && pC3) pUia->CreateOrCondition(pC12, pC3, &pPromptCond);
        if (!pPromptCond && pC1) { pPromptCond = pC1; pPromptCond->AddRef(); }

        if (pC1) pC1->Release();
        if (pC2) pC2->Release();
        if (pC3) pC3->Release();
        if (pC12) pC12->Release();

        bool loggedSuccess = false;
        int missCount = 0;

        while (InterlockedCompareExchange(ctx->pStop, 0, 0) == 0)
        {
            OwnWinEnumCtx enumCtx = { GetCurrentProcessId(), {} };
            if (ctx->hwndOwner && IsWindow(ctx->hwndOwner))
            {
                enumCtx.list.push_back(ctx->hwndOwner);
            }
            EnumWindows(EnumOwnLogonWinProc, reinterpret_cast<LPARAM>(&enumCtx));

            bool found = false;
            LONG foundY = 0;
            bool viaSpacer = false;

            for (size_t i = 0; i < enumCtx.list.size() && !found; ++i)
            {
                if (InterlockedCompareExchange(ctx->pStop, 0, 0) != 0) break;
                HWND hWin = enumCtx.list[i];

                // Skip duplicate owner handle
                bool dup = false;
                for (size_t j = 0; j < i; ++j)
                {
                    if (enumCtx.list[j] == hWin) { dup = true; break; }
                }
                if (dup) continue;

                IUIAutomationElement* pRoot = nullptr;
                if (SUCCEEDED(pUia->ElementFromHandle(hWin, &pRoot)) && pRoot)
                {
                    RECT rc = {};
                    if (pSpacerCond && QueryElementRect(pRoot, pSpacerCond, rc) && (rc.bottom - rc.top) >= 16)
                    {
                        foundY = (rc.top + rc.bottom) / 2;
                        found = true;
                        viaSpacer = true;
                    }
                    else if (pPromptCond && QueryElementRect(pRoot, pPromptCond, rc))
                    {
                        foundY = rc.top - static_cast<LONG>(42.0 * ctx->dipScale + 0.5);
                        found = true;
                        viaSpacer = false;
                    }
                    pRoot->Release();
                }
            }

            if (found)
            {
                InterlockedExchange(ctx->pAnchorCenterY, foundY);
                InterlockedExchange(ctx->pHasAnchor, 1);
                if (!loggedSuccess)
                {
                    std::ostringstream oss;
                    oss << "AnchorTracker: posisi terkunci via " << (viaSpacer ? "spacer" : "prompt") << " Y=" << foundY;
                    WriteLog(oss.str().c_str());
                    loggedSuccess = true;
                }
            }
            else if (!loggedSuccess)
            {
                missCount++;
                if (missCount == 12)
                {
                    WriteLog("AnchorTracker: elemen UIA tidak ditemukan, memakai fallback ui.ini");
                }
            }

            for (int k = 0; k < 4; ++k)
            {
                if (InterlockedCompareExchange(ctx->pStop, 0, 0) != 0) break;
                Sleep(30);
            }
        }

        if (pSpacerCond) pSpacerCond->Release();
        if (pPromptCond) pPromptCond->Release();
        pUia->Release();
    }
    else
    {
        WriteLog("AnchorTracker: CoCreateInstance CUIAutomation gagal, memakai fallback ui.ini");
    }

    if (SUCCEEDED(hrCom)) CoUninitialize();
    return 0;
}

static void RenderOverlayFrame(
    DWORD* px, int W, int H, double dipScale,
    double introSec, int state, double stateSec)
{
    const double kMaxAng = 40.0 * 3.14159265358979323846 / 180.0;

    double introT = EaseOutCubic(introSec / 0.50);
    double globalAlpha = introT;
    double globalScale = 0.80 + 0.20 * introT;
    double globalYOff  = (1.0 - introT) * 7.0;

    double tintR = 255.0, tintG = 255.0, tintB = 255.0;
    double shakeX = 0.0;

    double tapOffset = 0.0;
    double waveAlpha[3] = { 0.45, 0.45, 0.45 };

    if (state == OV_STATE_SCAN)
    {
        double scanTime = (introSec > 0.35) ? (introSec - 0.35) : 0.0;
        double phase = std::fmod(scanTime, 2.2) / 2.2;

        double glide = 0.0;
        if (phase < 0.32)
            glide = SmoothStep(0.0, 0.32, phase);
        else if (phase < 0.56)
            glide = 1.0;
        else if (phase < 0.90)
            glide = 1.0 - SmoothStep(0.56, 0.90, phase);
        else
            glide = 0.0;

        tapOffset = -3.0 + 6.5 * glide;

        for (int i = 0; i < 3; ++i)
        {
            double introWave = Clamp01((introSec - (0.12 + i * 0.08)) / 0.26);
            double peakCenter = 0.28 + i * 0.12;
            double dist = std::fabs(phase - peakCenter);
            if (dist > 0.5) dist = 1.0 - dist;
            double pulse = std::exp(-(dist * dist) / (2.0 * 0.11 * 0.11));
            waveAlpha[i] = introWave * (0.28 + 0.72 * pulse);
        }
    }
    else if (state == OV_STATE_ERROR)
    {
        if (stateSec < 0.48)
        {
            double decay = std::exp(-stateSec * 7.0);
            shakeX = 7.5 * decay * std::sin(stateSec * 42.0);
        }
        double redBlend = 1.0 - SmoothStep(1.7, 2.2, stateSec);
        tintR = 255.0;
        tintG = 255.0 - 135.0 * redBlend;
        tintB = 255.0 - 135.0 * redBlend;
    }

    const double cx = W * 0.5;
    const double cy = H * 0.5;
    const double invScale = 1.0 / (dipScale * globalScale);
    const double aa = 0.95 * invScale;

    for (int y = 0; y < H; ++y)
    {
        double dy = (y + 0.5 - cy) * invScale - globalYOff;
        for (int x = 0; x < W; ++x)
        {
            double dx = (x + 0.5 - cx) * invScale - shakeX;
            double aOut = 0.0;

            if (state == OV_STATE_SUCCESS)
            {
                double ringProg = EaseOutCubic(stateSec / 0.20);
                double checkProg = Clamp01((stateSec - 0.06) / 0.28);
                double rRing = 15.5 * (0.86 + 0.14 * ringProg);

                double dRing = std::fabs(std::hypot(dx, dy) - rRing);
                double aRing = Clamp01(0.5 + (1.25 - dRing) / aa) * ringProg;
                if (aRing > aOut) aOut = aRing;

                if (checkProg > 0.0)
                {
                    double p1 = Clamp01(checkProg / 0.40);
                    double p2 = Clamp01((checkProg - 0.40) / 0.60);
                    double ax = -6.5, ay = 0.5;
                    double bx = -1.5, by = 5.5;
                    double ex = 7.5,  ey = -5.0;

                    double d1 = SdSegment(dx, dy, ax, ay, ax + (bx - ax) * p1, ay + (by - ay) * p1);
                    double a1 = Clamp01(0.5 + (1.35 - d1) / aa);
                    if (a1 > aOut) aOut = a1;

                    if (p2 > 0.0)
                    {
                        double d2 = SdSegment(dx, dy, bx, by, bx + (ex - bx) * p2, by + (ey - by) * p2);
                        double a2 = Clamp01(0.5 + (1.35 - d2) / aa);
                        if (a2 > aOut) aOut = a2;
                    }
                }
            }
            else if (state == OV_STATE_ERROR)
            {
                double dRing = std::fabs(std::hypot(dx, dy) - 15.0);
                double aRing = Clamp01(0.5 + (1.25 - dRing) / aa);
                if (aRing > aOut) aOut = aRing;

                double d1 = SdSegment(dx, dy, -5.5, -5.5, 5.5, 5.5);
                double d2 = SdSegment(dx, dy, 5.5, -5.5, -5.5, 5.5);
                double aX = Clamp01(0.5 + (1.30 - (d1 < d2 ? d1 : d2)) / aa);
                if (aX > aOut) aOut = aX;
            }
            else
            {
                double cardX = -11.5 + tapOffset;

                double dCard = std::fabs(SdRoundBox(dx, dy, cardX, 0.0, 15.0, 10.5, 2.8));
                double aCard = Clamp01(0.5 + (1.15 - dCard) / aa);
                if (aCard > aOut) aOut = aCard;

                double dChip = std::fabs(SdRoundBox(dx, dy, cardX - 6.8, 0.0, 3.1, 2.4, 0.8));
                double aChip = Clamp01(0.5 + (0.85 - dChip) / aa) * 0.88;
                if (aChip > aOut) aOut = aChip;

                const double radii[3] = { 8.5, 14.5, 20.5 };
                for (int i = 0; i < 3; ++i)
                {
                    double dArc = SdArc(dx, dy, 5.5, 0.0, radii[i], kMaxAng);
                    double aArc = Clamp01(0.5 + (1.15 - dArc) / aa) * waveAlpha[i];
                    if (aArc > aOut) aOut = aArc;
                }
            }

            double finalA = Clamp01(aOut * globalAlpha);
            BYTE aByte = static_cast<BYTE>(finalA * 255.0 + 0.5);
            BYTE rByte = static_cast<BYTE>(tintR * finalA + 0.5);
            BYTE gByte = static_cast<BYTE>(tintG * finalA + 0.5);
            BYTE bByte = static_cast<BYTE>(tintB * finalA + 0.5);

            px[y * W + x] = (static_cast<DWORD>(aByte) << 24)
                          | (static_cast<DWORD>(rByte) << 16)
                          | (static_cast<DWORD>(gByte) << 8)
                          | static_cast<DWORD>(bByte);
        }
    }
}

static LRESULT CALLBACK OverlayWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg)
    {
    case WM_NCHITTEST:
        return HTTRANSPARENT;
    case WM_MOUSEACTIVATE:
        return MA_NOACTIVATE;
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

class CNfcProvider;

class CNfcCredential : public ICredentialProviderCredential2
{
public:
    CNfcCredential(CNfcProvider* pProvider, LPCWSTR pszSid, LPCWSTR pszQualifiedName);
    ~CNfcCredential();

    // IUnknown
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override;
    IFACEMETHODIMP_(ULONG) AddRef() override;
    IFACEMETHODIMP_(ULONG) Release() override;

    // ICredentialProviderCredential
    IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents* pcpce) override;
    IFACEMETHODIMP UnAdvise() override;
    IFACEMETHODIMP SetSelected(BOOL* pbAutoLogon) override;
    IFACEMETHODIMP SetDeselected() override;
    IFACEMETHODIMP GetFieldState(DWORD dwFieldID, CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs, CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) override;
    IFACEMETHODIMP GetStringValue(DWORD dwFieldID, LPWSTR* ppsz) override;
    IFACEMETHODIMP GetBitmapValue(DWORD dwFieldID, HBITMAP* phbmp) override;
    IFACEMETHODIMP GetCheckboxValue(DWORD dwFieldID, BOOL* pbChecked, LPWSTR* ppszLabel) override;
    IFACEMETHODIMP GetSubmitButtonValue(DWORD dwFieldID, DWORD* pdwAdjacentTo) override;
    IFACEMETHODIMP GetComboBoxValueCount(DWORD dwFieldID, DWORD* pcItems, DWORD* pdwSelectedItem) override;
    IFACEMETHODIMP GetComboBoxValueAt(DWORD dwFieldID, DWORD dwItem, LPWSTR* ppszItem) override;
    IFACEMETHODIMP SetStringValue(DWORD dwFieldID, LPCWSTR psz) override;
    IFACEMETHODIMP SetCheckboxValue(DWORD dwFieldID, BOOL bChecked) override;
    IFACEMETHODIMP SetComboBoxSelectedValue(DWORD dwFieldID, DWORD dwSelectedItem) override;
    IFACEMETHODIMP CommandLinkClicked(DWORD dwFieldID) override;
    IFACEMETHODIMP GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs, LPWSTR* ppszOptionalStatusText, CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override;
    IFACEMETHODIMP ReportResult(NTSTATUS ntsStatus, NTSTATUS ntsSubstatus, LPWSTR* ppszOptionalStatusText, CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override;

    // ICredentialProviderCredential2
    IFACEMETHODIMP GetUserSid(LPWSTR* sid) override;

    void TriggerSuccess();
    void TriggerError();

private:
    static DWORD WINAPI OverlayThreadProc(LPVOID param);
    void OverlayLoop();
    void StartOverlayIfReady();
    void StopOverlay();
    void PushStatusText(const std::wstring& text);

    LONG _cRef;
    CNfcProvider* _pProvider;
    std::wstring _sid;
    std::wstring _qualifiedUserName;

    CRITICAL_SECTION _cs;
    ICredentialProviderCredentialEvents* _pcpce;
    HWND _hwndOwner;
    HWND _hwndOverlay;
    HANDLE _hOverlayThread;
    volatile LONG _selected;
    volatile LONG _overlayStop;

    int _visualState;
    ULONGLONG _stateStartTick;
    ULONGLONG _revertTick;
    std::wstring _statusText;
};

class CNfcProvider : public ICredentialProvider, public ICredentialProviderSetUserArray
{
public:
    CNfcProvider();
    ~CNfcProvider();

    // IUnknown
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override;
    IFACEMETHODIMP_(ULONG) AddRef() override;
    IFACEMETHODIMP_(ULONG) Release() override;

    // ICredentialProvider
    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD dwFlags) override;
    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs) override;
    IFACEMETHODIMP Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) override;
    IFACEMETHODIMP UnAdvise() override;
    IFACEMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount) override;
    IFACEMETHODIMP GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) override;
    IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) override;
    IFACEMETHODIMP GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) override;

    // ICredentialProviderSetUserArray
    IFACEMETHODIMP SetUserArray(ICredentialProviderUserArray* users) override;

    bool IsCardAuthorized() const { return _cardAuthorized != 0; }
    bool TakeCardAuth() { return InterlockedExchange(&_cardAuthorized, 0) != 0; }

private:
    static DWORD WINAPI MonitorThreadProc(LPVOID param);
    void MonitorLoop();
    void StopMonitor();

    LONG _cRef;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO _cpus;
    CNfcCredential* _pCredential;

    CRITICAL_SECTION _cs;
    ICredentialProviderEvents* _pcpe;
    UINT_PTR _upAdviseContext;
    HANDLE _hThread;
    SCARDCONTEXT _activeCtx;
    volatile LONG _stopFlag;
    volatile LONG _cardAuthorized;
};

// ---------------- CNfcCredential ----------------

CNfcCredential::CNfcCredential(CNfcProvider* pProvider, LPCWSTR pszSid, LPCWSTR pszQualifiedName)
    : _cRef(1),
      _pProvider(pProvider),
      _sid(pszSid ? pszSid : L""),
      _qualifiedUserName(pszQualifiedName ? pszQualifiedName : L""),
      _pcpce(nullptr),
      _hwndOwner(nullptr),
      _hwndOverlay(nullptr),
      _hOverlayThread(nullptr),
      _selected(0),
      _overlayStop(0),
      _visualState(OV_STATE_SCAN),
      _stateStartTick(0),
      _revertTick(0),
      _statusText(kDefaultPrompt)
{
    InitializeCriticalSection(&_cs);
    DllAddRef();
}

CNfcCredential::~CNfcCredential()
{
    StopOverlay();
    EnterCriticalSection(&_cs);
    if (_pcpce)
    {
        _pcpce->Release();
        _pcpce = nullptr;
    }
    LeaveCriticalSection(&_cs);
    DeleteCriticalSection(&_cs);
    DllRelease();
}

IFACEMETHODIMP CNfcCredential::QueryInterface(REFIID riid, void** ppv)
{
    if (!ppv) return E_INVALIDARG;
    *ppv = nullptr;
    if (riid == __uuidof(IUnknown) || riid == __uuidof(ICredentialProviderCredential) || riid == __uuidof(ICredentialProviderCredential2))
    {
        *ppv = static_cast<ICredentialProviderCredential2*>(this);
        AddRef();
        return S_OK;
    }
    return E_NOINTERFACE;
}

IFACEMETHODIMP_(ULONG) CNfcCredential::AddRef() { return InterlockedIncrement(&_cRef); }

IFACEMETHODIMP_(ULONG) CNfcCredential::Release()
{
    LONG c = InterlockedDecrement(&_cRef);
    if (c == 0) delete this;
    return c;
}

IFACEMETHODIMP CNfcCredential::Advise(ICredentialProviderCredentialEvents* pcpce)
{
    StopOverlay();

    HWND hwndOwner = nullptr;
    if (pcpce)
    {
        pcpce->OnCreatingWindow(&hwndOwner);
    }

    EnterCriticalSection(&_cs);
    if (_pcpce)
    {
        _pcpce->Release();
        _pcpce = nullptr;
    }
    _pcpce = pcpce;
    if (_pcpce) _pcpce->AddRef();
    _hwndOwner = hwndOwner;
    LeaveCriticalSection(&_cs);

    StartOverlayIfReady();
    return S_OK;
}

IFACEMETHODIMP CNfcCredential::UnAdvise()
{
    StopOverlay();
    EnterCriticalSection(&_cs);
    if (_pcpce)
    {
        _pcpce->Release();
        _pcpce = nullptr;
    }
    _hwndOwner = nullptr;
    LeaveCriticalSection(&_cs);
    return S_OK;
}

IFACEMETHODIMP CNfcCredential::SetSelected(BOOL* pbAutoLogon)
{
    bool auth = (_pProvider && _pProvider->IsCardAuthorized());

    HWND hwndOwner = nullptr;
    ICredentialProviderCredentialEvents* pEvents = nullptr;
    EnterCriticalSection(&_cs);
    if (_pcpce)
    {
        pEvents = _pcpce;
        pEvents->AddRef();
    }
    LeaveCriticalSection(&_cs);

    if (pEvents)
    {
        pEvents->OnCreatingWindow(&hwndOwner);
        pEvents->Release();
    }

    EnterCriticalSection(&_cs);
    if (hwndOwner) _hwndOwner = hwndOwner;
    if (!auth)
    {
        _visualState = OV_STATE_SCAN;
        _stateStartTick = GetTickCount64();
        _revertTick = 0;
        _statusText = kDefaultPrompt;
    }
    LeaveCriticalSection(&_cs);

    InterlockedExchange(&_selected, 1);
    StartOverlayIfReady();

    if (pbAutoLogon)
    {
        *pbAutoLogon = auth ? TRUE : FALSE;
    }
    return S_OK;
}

IFACEMETHODIMP CNfcCredential::SetDeselected()
{
    InterlockedExchange(&_selected, 0);
    StopOverlay();
    return S_OK;
}

void CNfcCredential::StartOverlayIfReady()
{
    EnterCriticalSection(&_cs);
    if (_selected != 0 && _hOverlayThread == nullptr)
    {
        InterlockedExchange(&_overlayStop, 0);
        _hOverlayThread = CreateThread(nullptr, 0, OverlayThreadProc, this, 0, nullptr);
    }
    LeaveCriticalSection(&_cs);
}

void CNfcCredential::StopOverlay()
{
    InterlockedExchange(&_overlayStop, 1);

    HWND hWnd = nullptr;
    HANDLE hThread = nullptr;
    EnterCriticalSection(&_cs);
    hWnd = _hwndOverlay;
    hThread = _hOverlayThread;
    _hOverlayThread = nullptr;
    LeaveCriticalSection(&_cs);

    if (hWnd)
    {
        ShowWindowAsync(hWnd, SW_HIDE);
        PostMessageW(hWnd, WM_CLOSE, 0, 0);
    }

    if (hThread)
    {
        WaitForSingleObject(hThread, 2000);
        CloseHandle(hThread);
    }
}

void CNfcCredential::PushStatusText(const std::wstring& text)
{
    ICredentialProviderCredentialEvents* pEvents = nullptr;
    EnterCriticalSection(&_cs);
    _statusText = text;
    if (_pcpce)
    {
        pEvents = _pcpce;
        pEvents->AddRef();
    }
    LeaveCriticalSection(&_cs);

    if (pEvents)
    {
        pEvents->SetFieldString(this, 3, text.c_str());
        pEvents->Release();
    }
}

void CNfcCredential::TriggerSuccess()
{
    ULONGLONG now = GetTickCount64();
    EnterCriticalSection(&_cs);
    _visualState = OV_STATE_SUCCESS;
    _stateStartTick = now;
    _revertTick = now + 3500;
    LeaveCriticalSection(&_cs);

    PushStatusText(kSigningPrompt);
}

void CNfcCredential::TriggerError()
{
    ULONGLONG now = GetTickCount64();
    EnterCriticalSection(&_cs);
    _visualState = OV_STATE_ERROR;
    _stateStartTick = now;
    _revertTick = now + 2300;
    LeaveCriticalSection(&_cs);

    PushStatusText(kErrorPrompt);
}

DWORD WINAPI CNfcCredential::OverlayThreadProc(LPVOID param)
{
    auto* self = static_cast<CNfcCredential*>(param);
    self->OverlayLoop();
    return 0;
}

void CNfcCredential::OverlayLoop()
{
    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = OverlayWndProc;
    wc.hInstance = g_hInst;
    wc.lpszClassName = kOverlayClass;
    RegisterClassExW(&wc);

    HWND hwndOwner = nullptr;
    EnterCriticalSection(&_cs);
    hwndOwner = _hwndOwner;
    LeaveCriticalSection(&_cs);

    UiConfig cfg = LoadUiConfig();

    RECT rcMon = { 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN) };
    HMONITOR hMon = MonitorFromWindow(hwndOwner ? hwndOwner : GetForegroundWindow(), MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi = {};
    mi.cbSize = sizeof(mi);
    if (hMon && GetMonitorInfoW(hMon, &mi))
    {
        rcMon = mi.rcMonitor;
    }

    UINT dpi = GetEffectiveDpi(hwndOwner);
    double dipScale = (dpi / 96.0) * (cfg.scalePercent / 100.0);

    int W = static_cast<int>(136.0 * dipScale + 0.5);
    int H = static_cast<int>(84.0 * dipScale + 0.5);
    if (W < 64) W = 64;
    if (H < 44) H = 44;

    int monW = rcMon.right - rcMon.left;
    int monH = rcMon.bottom - rcMon.top;
    int posX = rcMon.left + (monW - W) / 2;
    int fallbackY = rcMon.top + (monH * cfg.yPercent) / 100 - H / 2 + cfg.yOffsetPx;

    // Start background UIA anchor tracker thread
    volatile LONG hasAnchor = 0;
    volatile LONG anchorCenterY = 0;
    AnchorTrackCtx anchorCtx = { hwndOwner, dipScale, &_overlayStop, &hasAnchor, &anchorCenterY };
    HANDLE hAnchorThread = CreateThread(nullptr, 0, AnchorTrackerProc, &anchorCtx, 0, nullptr);

    // Wait briefly (max 100ms) for first UIA hit so initial frame appears without jump
    for (int w = 0; w < 10; ++w)
    {
        if (InterlockedCompareExchange(&hasAnchor, 0, 0) != 0 ||
            InterlockedCompareExchange(&_overlayStop, 0, 0) != 0)
        {
            break;
        }
        Sleep(10);
    }

    int initY = fallbackY;
    if (InterlockedCompareExchange(&hasAnchor, 0, 0) != 0)
    {
        initY = static_cast<int>(InterlockedCompareExchange(&anchorCenterY, 0, 0)) - H / 2 + cfg.yOffsetPx;
    }

    DWORD exStyle = WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW | WS_EX_TOPMOST;
    HWND hwnd = CreateWindowExW(
        exStyle, kOverlayClass, L"", WS_POPUP,
        posX, initY, W, H,
        hwndOwner, nullptr, g_hInst, nullptr);

    if (!hwnd)
    {
        WriteLog("OverlayLoop: CreateWindowExW gagal");
        InterlockedExchange(&_overlayStop, 1);
        if (hAnchorThread) { WaitForSingleObject(hAnchorThread, 1000); CloseHandle(hAnchorThread); }
        return;
    }

    EnterCriticalSection(&_cs);
    _hwndOverlay = hwnd;
    bool stoppedEarly = (InterlockedCompareExchange(&_overlayStop, 0, 0) != 0);
    LeaveCriticalSection(&_cs);

    if (stoppedEarly)
    {
        DestroyWindow(hwnd);
        EnterCriticalSection(&_cs);
        _hwndOverlay = nullptr;
        LeaveCriticalSection(&_cs);
        if (hAnchorThread) { WaitForSingleObject(hAnchorThread, 1000); CloseHandle(hAnchorThread); }
        return;
    }

    BITMAPINFO bmi = {};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = W;
    bmi.bmiHeader.biHeight = -H;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void* bits = nullptr;
    HDC hdcScreen = GetDC(nullptr);
    HDC hdcMem = CreateCompatibleDC(hdcScreen);
    HBITMAP hbmp = CreateDIBSection(hdcScreen, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    HBITMAP hOldBmp = (hbmp && hdcMem) ? (HBITMAP)SelectObject(hdcMem, hbmp) : nullptr;

    ULONGLONG startTick = GetTickCount64();
    ULONGLONG lastCurtainCheck = 0;
    bool isVisible = false;
    bool anchorSnapped = (InterlockedCompareExchange(&hasAnchor, 0, 0) != 0);
    double curY = static_cast<double>(initY);

    if (hbmp && bits && hdcMem && hdcScreen)
    {
        while (InterlockedCompareExchange(&_overlayStop, 0, 0) == 0 &&
               InterlockedCompareExchange(&_selected, 0, 0) != 0)
        {
            MSG msg;
            while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE))
            {
                if (msg.message == WM_QUIT)
                {
                    InterlockedExchange(&_overlayStop, 1);
                    break;
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            if (InterlockedCompareExchange(&_overlayStop, 0, 0) != 0) break;

            ULONGLONG now = GetTickCount64();

            // Compute smoothly tracked target Y
            double targetY = static_cast<double>(fallbackY);
            if (InterlockedCompareExchange(&hasAnchor, 0, 0) != 0)
            {
                LONG aY = InterlockedCompareExchange(&anchorCenterY, 0, 0);
                targetY = static_cast<double>(aY - H / 2 + cfg.yOffsetPx);
                if (!anchorSnapped)
                {
                    curY = targetY;
                    anchorSnapped = true;
                }
            }

            double diffY = targetY - curY;
            if (std::fabs(diffY) < 0.75)
                curY = targetY;
            else
                curY += diffY * 0.35;

            int drawY = static_cast<int>(curY + (curY >= 0.0 ? 0.5 : -0.5));

            if (now - lastCurtainCheck >= 120)
            {
                lastCurtainCheck = now;
                bool curtainUp = IsLockCurtainForeground();
                if (curtainUp && isVisible)
                {
                    ShowWindow(hwnd, SW_HIDE);
                    isVisible = false;
                }
                else if (!curtainUp && !isVisible)
                {
                    ShowWindow(hwnd, SW_SHOWNA);
                    SetWindowPos(hwnd, HWND_TOPMOST, posX, drawY, W, H, SWP_NOACTIVATE | SWP_SHOWWINDOW);
                    isVisible = true;
                }
            }

            if (isVisible)
            {
                int curState = OV_STATE_SCAN;
                ULONGLONG stStart = startTick;
                bool shouldRevert = false;

                EnterCriticalSection(&_cs);
                if (_visualState != OV_STATE_SCAN && _revertTick != 0 && now >= _revertTick)
                {
                    _visualState = OV_STATE_SCAN;
                    _stateStartTick = now;
                    _revertTick = 0;
                    shouldRevert = true;
                }
                curState = _visualState;
                stStart = _stateStartTick;
                LeaveCriticalSection(&_cs);

                if (shouldRevert)
                {
                    PushStatusText(kDefaultPrompt);
                }

                double introSec = (now - startTick) / 1000.0;
                double stateSec = (now >= stStart) ? ((now - stStart) / 1000.0) : 0.0;

                RenderOverlayFrame(static_cast<DWORD*>(bits), W, H, dipScale, introSec, curState, stateSec);

                POINT ptSrc = { 0, 0 };
                POINT ptDst = { posX, drawY };
                SIZE sz = { W, H };
                BLENDFUNCTION bf = {};
                bf.BlendOp = AC_SRC_OVER;
                bf.SourceConstantAlpha = 255;
                bf.AlphaFormat = AC_SRC_ALPHA;

                UpdateLayeredWindow(hwnd, hdcScreen, &ptDst, &sz, hdcMem, &ptSrc, 0, &bf, ULW_ALPHA);
            }

            Sleep(16);
        }
    }

    InterlockedExchange(&_overlayStop, 1);

    if (hOldBmp && hdcMem) SelectObject(hdcMem, hOldBmp);
    if (hbmp) DeleteObject(hbmp);
    if (hdcMem) DeleteDC(hdcMem);
    if (hdcScreen) ReleaseDC(nullptr, hdcScreen);

    if (IsWindow(hwnd))
    {
        ShowWindow(hwnd, SW_HIDE);
        DestroyWindow(hwnd);
    }

    MSG drain;
    while (PeekMessageW(&drain, nullptr, 0, 0, PM_REMOVE)) {}

    EnterCriticalSection(&_cs);
    _hwndOverlay = nullptr;
    LeaveCriticalSection(&_cs);

    if (hAnchorThread)
    {
        WaitForSingleObject(hAnchorThread, 1200);
        CloseHandle(hAnchorThread);
    }
}

IFACEMETHODIMP CNfcCredential::GetFieldState(DWORD dwFieldID, CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs, CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis)
{
    if (dwFieldID >= 4) return E_INVALIDARG;
    if (pcpfis) *pcpfis = CPFIS_NONE;
    if (pcpfs)
    {
        if (dwFieldID == 0)      *pcpfs = CPFS_DISPLAY_IN_BOTH;
        else if (dwFieldID == 1) *pcpfs = CPFS_HIDDEN;
        else                     *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
    }
    return S_OK;
}

IFACEMETHODIMP CNfcCredential::GetStringValue(DWORD dwFieldID, LPWSTR* ppsz)
{
    if (!ppsz) return E_INVALIDARG;
    if (dwFieldID == 1) return SHStrDupW(L"NFC Card", ppsz);
    if (dwFieldID == 2) return SHStrDupW(kSpacerText, ppsz);
    if (dwFieldID == 3)
    {
        EnterCriticalSection(&_cs);
        std::wstring s = _statusText;
        LeaveCriticalSection(&_cs);
        return SHStrDupW(s.c_str(), ppsz);
    }
    return E_INVALIDARG;
}

IFACEMETHODIMP CNfcCredential::GetBitmapValue(DWORD dwFieldID, HBITMAP* phbmp)
{
    if (!phbmp) return E_INVALIDARG;
    *phbmp = nullptr;
    if (dwFieldID == 0)
    {
        *phbmp = CreateNfcIconBitmap();
        return (*phbmp != nullptr) ? S_OK : E_OUTOFMEMORY;
    }
    return E_NOTIMPL;
}

IFACEMETHODIMP CNfcCredential::GetCheckboxValue(DWORD, BOOL*, LPWSTR*) { return E_NOTIMPL; }
IFACEMETHODIMP CNfcCredential::GetSubmitButtonValue(DWORD, DWORD*) { return E_NOTIMPL; }
IFACEMETHODIMP CNfcCredential::GetComboBoxValueCount(DWORD, DWORD*, DWORD*) { return E_NOTIMPL; }
IFACEMETHODIMP CNfcCredential::GetComboBoxValueAt(DWORD, DWORD, LPWSTR*) { return E_NOTIMPL; }
IFACEMETHODIMP CNfcCredential::SetStringValue(DWORD, LPCWSTR) { return E_NOTIMPL; }
IFACEMETHODIMP CNfcCredential::SetCheckboxValue(DWORD, BOOL) { return E_NOTIMPL; }
IFACEMETHODIMP CNfcCredential::SetComboBoxSelectedValue(DWORD, DWORD) { return E_NOTIMPL; }
IFACEMETHODIMP CNfcCredential::CommandLinkClicked(DWORD) { return E_NOTIMPL; }

IFACEMETHODIMP CNfcCredential::GetUserSid(LPWSTR* sid)
{
    if (!sid) return E_INVALIDARG;
    return SHStrDupW(_sid.c_str(), sid);
}

IFACEMETHODIMP CNfcCredential::GetSerialization(
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
    LPWSTR* ppszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    if (!pcpgsr || !pcpcs) return E_INVALIDARG;

    *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    ZeroMemory(pcpcs, sizeof(*pcpcs));
    if (ppszOptionalStatusText) *ppszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

    if (!_pProvider || !_pProvider->TakeCardAuth())
    {
        if (ppszOptionalStatusText) SHStrDupW(L"Tap your NFC card first.", ppszOptionalStatusText);
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_WARNING;
        return S_OK;
    }

    std::vector<wchar_t> passBuf;
    if (!DecryptPass(passBuf))
    {
        WriteLog("GetSerialization: gagal dekripsi cred.dat");
        if (ppszOptionalStatusText) SHStrDupW(L"Unable to read credentials. Please run NfcSetup again.", ppszOptionalStatusText);
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
        return S_OK;
    }

    ULONG ulAuthPackage = 0;
    HRESULT hr = GetNegotiatePkg(&ulAuthPackage);
    if (FAILED(hr))
    {
        SecureZeroMemory(passBuf.data(), passBuf.size() * sizeof(wchar_t));
        WriteLog("GetSerialization: LsaLookup Negotiate gagal");
        return hr;
    }

    std::vector<wchar_t> userBuf(_qualifiedUserName.begin(), _qualifiedUserName.end());
    userBuf.push_back(L'\0');

    DWORD cbPacked = 0;
    CredPackAuthenticationBufferW(0, userBuf.data(), passBuf.data(), nullptr, &cbPacked);
    if (cbPacked == 0)
    {
        SecureZeroMemory(passBuf.data(), passBuf.size() * sizeof(wchar_t));
        WriteLog("GetSerialization: CredPack size=0");
        return E_FAIL;
    }

    BYTE* pPacked = (BYTE*)CoTaskMemAlloc(cbPacked);
    if (!pPacked)
    {
        SecureZeroMemory(passBuf.data(), passBuf.size() * sizeof(wchar_t));
        return E_OUTOFMEMORY;
    }

    BOOL ok = CredPackAuthenticationBufferW(0, userBuf.data(), passBuf.data(), pPacked, &cbPacked);
    SecureZeroMemory(passBuf.data(), passBuf.size() * sizeof(wchar_t));

    if (!ok)
    {
        CoTaskMemFree(pPacked);
        WriteLog("GetSerialization: CredPack gagal");
        return E_FAIL;
    }

    pcpcs->ulAuthenticationPackage = ulAuthPackage;
    pcpcs->clsidCredentialProvider = CLSID_NfcLogonProvider;
    pcpcs->rgbSerialization = pPacked;
    pcpcs->cbSerialization = cbPacked;
    *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;

    WriteLog("GetSerialization: paket kredensial dikirim ke LogonUI");
    return S_OK;
}

IFACEMETHODIMP CNfcCredential::ReportResult(
    NTSTATUS ntsStatus,
    NTSTATUS ntsSubstatus,
    LPWSTR* ppszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    if (ppszOptionalStatusText) *ppszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

    if (ntsStatus != 0)
    {
        std::ostringstream oss;
        oss << "ReportResult gagal: status=0x" << std::hex << ntsStatus << " sub=0x" << ntsSubstatus;
        WriteLog(oss.str().c_str());

        TriggerError();
        if (ppszOptionalStatusText)
        {
            SHStrDupW(L"Sign-in failed. Make sure your Microsoft account password in NfcSetup is correct.", ppszOptionalStatusText);
        }
        if (pcpsiOptionalStatusIcon)
        {
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
        }
    }
    return S_OK;
}

// ---------------- CNfcProvider ----------------

CNfcProvider::CNfcProvider()
    : _cRef(1),
      _cpus(CPUS_INVALID),
      _pCredential(nullptr),
      _pcpe(nullptr),
      _upAdviseContext(0),
      _hThread(nullptr),
      _activeCtx(0),
      _stopFlag(0),
      _cardAuthorized(0)
{
    InitializeCriticalSection(&_cs);
    DllAddRef();
}

CNfcProvider::~CNfcProvider()
{
    StopMonitor();
    if (_pCredential)
    {
        _pCredential->Release();
        _pCredential = nullptr;
    }
    DeleteCriticalSection(&_cs);
    DllRelease();
}

IFACEMETHODIMP CNfcProvider::QueryInterface(REFIID riid, void** ppv)
{
    if (!ppv) return E_INVALIDARG;
    *ppv = nullptr;
    if (riid == __uuidof(IUnknown) || riid == __uuidof(ICredentialProvider))
    {
        *ppv = static_cast<ICredentialProvider*>(this);
        AddRef();
        return S_OK;
    }
    if (riid == __uuidof(ICredentialProviderSetUserArray))
    {
        *ppv = static_cast<ICredentialProviderSetUserArray*>(this);
        AddRef();
        return S_OK;
    }
    return E_NOINTERFACE;
}

IFACEMETHODIMP_(ULONG) CNfcProvider::AddRef() { return InterlockedIncrement(&_cRef); }

IFACEMETHODIMP_(ULONG) CNfcProvider::Release()
{
    LONG c = InterlockedDecrement(&_cRef);
    if (c == 0) delete this;
    return c;
}

IFACEMETHODIMP CNfcProvider::SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD)
{
    if (cpus == CPUS_LOGON || cpus == CPUS_UNLOCK_WORKSTATION)
    {
        _cpus = cpus;
        return S_OK;
    }
    return E_NOTIMPL;
}

IFACEMETHODIMP CNfcProvider::SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*)
{
    return E_NOTIMPL;
}

IFACEMETHODIMP CNfcProvider::SetUserArray(ICredentialProviderUserArray* users)
{
    if (!users) return E_INVALIDARG;

    StopMonitor();
    if (_pCredential)
    {
        _pCredential->Release();
        _pCredential = nullptr;
    }

    std::wstring targetSid = ReadTargetSid();
    if (targetSid.empty())
    {
        WriteLog("SetUserArray: sid.txt kosong atau tidak ditemukan");
        return S_OK;
    }

    DWORD count = 0;
    if (FAILED(users->GetCount(&count))) return S_OK;

    for (DWORD i = 0; i < count; ++i)
    {
        ICredentialProviderUser* pUser = nullptr;
        if (SUCCEEDED(users->GetAt(i, &pUser)) && pUser)
        {
            LPWSTR pszSid = nullptr;
            if (SUCCEEDED(pUser->GetSid(&pszSid)) && pszSid)
            {
                if (_wcsicmp(pszSid, targetSid.c_str()) == 0)
                {
                    LPWSTR pszName = nullptr;
                    if (FAILED(pUser->GetStringValue(PKEY_Identity_QualifiedUserName, &pszName)) || !pszName)
                    {
                        pUser->GetStringValue(PKEY_Identity_UserName, &pszName);
                    }
                    if (pszName)
                    {
                        _pCredential = new (std::nothrow) CNfcCredential(this, pszSid, pszName);
                        CoTaskMemFree(pszName);
                        WriteLog("SetUserArray: target user SID cocok, tile NFC aktif");
                    }
                    CoTaskMemFree(pszSid);
                    pUser->Release();
                    break;
                }
                CoTaskMemFree(pszSid);
            }
            pUser->Release();
        }
    }

    return S_OK;
}

IFACEMETHODIMP CNfcProvider::Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext)
{
    StopMonitor();

    EnterCriticalSection(&_cs);
    _pcpe = pcpe;
    if (_pcpe) _pcpe->AddRef();
    _upAdviseContext = upAdviseContext;
    InterlockedExchange(&_stopFlag, 0);

    if (_pCredential && _pcpe)
    {
        _hThread = CreateThread(nullptr, 0, MonitorThreadProc, this, 0, nullptr);
    }
    LeaveCriticalSection(&_cs);

    return S_OK;
}

IFACEMETHODIMP CNfcProvider::UnAdvise()
{
    StopMonitor();
    return S_OK;
}

void CNfcProvider::StopMonitor()
{
    InterlockedExchange(&_stopFlag, 1);

    HANDLE hThread = nullptr;
    EnterCriticalSection(&_cs);
    if (_activeCtx != 0)
    {
        SCardCancel(_activeCtx);
    }
    hThread = _hThread;
    _hThread = nullptr;
    if (_pcpe)
    {
        _pcpe->Release();
        _pcpe = nullptr;
    }
    _upAdviseContext = 0;
    LeaveCriticalSection(&_cs);

    if (hThread)
    {
        WaitForSingleObject(hThread, 2500);
        CloseHandle(hThread);
    }
}

IFACEMETHODIMP CNfcProvider::GetFieldDescriptorCount(DWORD* pdwCount)
{
    if (!pdwCount) return E_INVALIDARG;
    *pdwCount = 4;
    return S_OK;
}

IFACEMETHODIMP CNfcProvider::GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd)
{
    if (!ppcpfd || dwIndex >= 4) return E_INVALIDARG;

    auto* pfd = (CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*)CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR));
    if (!pfd) return E_OUTOFMEMORY;
    ZeroMemory(pfd, sizeof(*pfd));

    pfd->dwFieldID = dwIndex;
    LPCWSTR label = L"";
    if (dwIndex == 0)
    {
        pfd->cpft = CPFT_TILE_IMAGE;
        pfd->guidFieldType = CPFG_CREDENTIAL_PROVIDER_LOGO;
        label = L"NFC Card";
    }
    else if (dwIndex == 1)
    {
        pfd->cpft = CPFT_SMALL_TEXT;
        pfd->guidFieldType = CPFG_CREDENTIAL_PROVIDER_LABEL;
        label = L"NFC Card";
    }
    else if (dwIndex == 2)
    {
        pfd->cpft = CPFT_LARGE_TEXT;
        pfd->guidFieldType = GUID_NULL;
        label = L"NFC Spacer";
    }
    else
    {
        pfd->cpft = CPFT_SMALL_TEXT;
        pfd->guidFieldType = GUID_NULL;
        label = L"Prompt";
    }

    HRESULT hr = SHStrDupW(label, &pfd->pszLabel);
    if (FAILED(hr))
    {
        CoTaskMemFree(pfd);
        return hr;
    }

    *ppcpfd = pfd;
    return S_OK;
}

IFACEMETHODIMP CNfcProvider::GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault)
{
    if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault) return E_INVALIDARG;

    if (!_pCredential)
    {
        *pdwCount = 0;
        *pdwDefault = CREDENTIAL_PROVIDER_NO_DEFAULT;
        *pbAutoLogonWithDefault = FALSE;
        return S_OK;
    }

    *pdwCount = 1;
    if (IsCardAuthorized())
    {
        *pdwDefault = 0;
        *pbAutoLogonWithDefault = TRUE;
    }
    else
    {
        *pdwDefault = CREDENTIAL_PROVIDER_NO_DEFAULT;
        *pbAutoLogonWithDefault = FALSE;
    }
    return S_OK;
}

IFACEMETHODIMP CNfcProvider::GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc)
{
    if (!ppcpc || dwIndex != 0 || !_pCredential) return E_INVALIDARG;
    *ppcpc = _pCredential;
    _pCredential->AddRef();
    return S_OK;
}

DWORD WINAPI CNfcProvider::MonitorThreadProc(LPVOID param)
{
    auto* self = static_cast<CNfcProvider*>(param);
    self->MonitorLoop();
    return 0;
}

void CNfcProvider::MonitorLoop()
{
    WriteLog("MonitorLoop: mulai memantau NFC di layar kunci");

    while (InterlockedCompareExchange(&_stopFlag, 0, 0) == 0)
    {
        SCARDCONTEXT ctx = 0;
        LONG ret = SCardEstablishContext(SCARD_SCOPE_SYSTEM, nullptr, nullptr, &ctx);
        if (ret != SCARD_S_SUCCESS)
        {
            ret = SCardEstablishContext(SCARD_SCOPE_USER, nullptr, nullptr, &ctx);
        }
        if (ret != SCARD_S_SUCCESS)
        {
            Sleep(1000);
            continue;
        }

        EnterCriticalSection(&_cs);
        _activeCtx = ctx;
        LeaveCriticalSection(&_cs);

        std::wstring reader = FindNfcReader(ctx);
        if (!reader.empty())
        {
            SCARD_READERSTATEW state = {};
            state.szReader = reader.c_str();
            state.dwCurrentState = SCARD_STATE_UNAWARE;

            ret = SCardGetStatusChangeW(ctx, 0, &state, 1);
            if (ret == SCARD_S_SUCCESS)
            {
                state.dwCurrentState = state.dwEventState;
                bool wasPresent = (state.dwEventState & SCARD_STATE_PRESENT) != 0;

                while (InterlockedCompareExchange(&_stopFlag, 0, 0) == 0)
                {
                    ret = SCardGetStatusChangeW(ctx, 1000, &state, 1);
                    if (ret == SCARD_E_TIMEOUT) continue;
                    if (ret != SCARD_S_SUCCESS) break;

                    bool isPresent = (state.dwEventState & SCARD_STATE_PRESENT) != 0;
                    state.dwCurrentState = state.dwEventState;

                    if (isPresent && !wasPresent)
                    {
                        std::string uid;
                        for (int attempt = 0; attempt < 2 && uid.empty(); ++attempt)
                        {
                            Sleep(attempt == 0 ? 80 : 120);
                            uid = ReadUidOnce(ctx, reader);
                        }

                        if (!uid.empty() && IsUidAllowed(uid))
                        {
                            WriteLog("MonitorLoop: kartu valid terdeteksi, memicu auto-login");
                            if (_pCredential)
                            {
                                _pCredential->TriggerSuccess();
                                Sleep(240);
                            }
                            InterlockedExchange(&_cardAuthorized, 1);

                            ICredentialProviderEvents* pcpeLocal = nullptr;
                            UINT_PTR ctxLocal = 0;
                            EnterCriticalSection(&_cs);
                            if (_pcpe)
                            {
                                pcpeLocal = _pcpe;
                                pcpeLocal->AddRef();
                                ctxLocal = _upAdviseContext;
                            }
                            LeaveCriticalSection(&_cs);

                            if (pcpeLocal)
                            {
                                pcpeLocal->CredentialsChanged(ctxLocal);
                                pcpeLocal->Release();
                            }

                            Sleep(2500);
                        }
                        else if (!uid.empty())
                        {
                            WriteLog("MonitorLoop: kartu tidak terdaftar ditempel");
                            if (_pCredential)
                            {
                                _pCredential->TriggerError();
                            }
                        }
                    }

                    wasPresent = isPresent;
                }
            }
        }

        EnterCriticalSection(&_cs);
        _activeCtx = 0;
        LeaveCriticalSection(&_cs);
        SCardReleaseContext(ctx);

        if (InterlockedCompareExchange(&_stopFlag, 0, 0) == 0)
        {
            Sleep(800);
        }
    }

    WriteLog("MonitorLoop: berhenti bersih");
}

// ---------------- Class Factory & DLL Exports ----------------

class CClassFactory : public IClassFactory
{
public:
    CClassFactory() : _cRef(1) { DllAddRef(); }
    ~CClassFactory() { DllRelease(); }

    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override
    {
        if (!ppv) return E_INVALIDARG;
        *ppv = nullptr;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(IClassFactory))
        {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&_cRef); }
    IFACEMETHODIMP_(ULONG) Release() override
    {
        LONG c = InterlockedDecrement(&_cRef);
        if (c == 0) delete this;
        return c;
    }

    IFACEMETHODIMP CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppv) override
    {
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        auto* p = new (std::nothrow) CNfcProvider();
        if (!p) return E_OUTOFMEMORY;
        HRESULT hr = p->QueryInterface(riid, ppv);
        p->Release();
        return hr;
    }

    IFACEMETHODIMP LockServer(BOOL fLock) override
    {
        if (fLock) DllAddRef(); else DllRelease();
        return S_OK;
    }

private:
    LONG _cRef;
};

STDAPI DllCanUnloadNow()
{
    return (g_cDllRef > 0) ? S_FALSE : S_OK;
}

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv)
{
    if (rclsid != CLSID_NfcLogonProvider) return CLASS_E_CLASSNOTAVAILABLE;
    auto* cf = new (std::nothrow) CClassFactory();
    if (!cf) return E_OUTOFMEMORY;
    HRESULT hr = cf->QueryInterface(riid, ppv);
    cf->Release();
    return hr;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD dwReason, LPVOID)
{
    if (dwReason == DLL_PROCESS_ATTACH)
    {
        g_hInst = hinst;
        DisableThreadLibraryCalls(hinst);
    }
    else if (dwReason == DLL_PROCESS_DETACH)
    {
        UnregisterClassW(kOverlayClass, hinst);
    }
    return TRUE;
}
