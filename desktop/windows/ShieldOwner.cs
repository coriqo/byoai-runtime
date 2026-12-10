using System.Runtime.InteropServices;
using System.Text;

namespace CoriqoShield;

/// Who is listening on Shield's port? Any program on this PC can take
/// 127.0.0.1:<port> while Shield is not running, so the window (and the
/// tray's status) only trust that port when the program listening on it is
/// the byoai-shield.exe installed next to this app.
public static class ShieldOwner
{
    public static readonly string InstallDir =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Coriqo Shield");
    public static string ShieldExe => Path.Combine(InstallDir, "byoai-shield.exe");

    public enum Owner { Nobody, Shield, Other }

    /// Who listens on 127.0.0.1:<port> (IPv4 loopback or any-address).
    public static Owner Check(int port)
    {
        var pid = ListenerPid(port);
        if (pid is null) return Owner.Nobody;
        var path = ImagePath(pid.Value);
        return path != null && string.Equals(Path.GetFullPath(path), Path.GetFullPath(ShieldExe),
            StringComparison.OrdinalIgnoreCase) ? Owner.Shield : Owner.Other;
    }

    private const int AF_INET = 2;
    private const int TCP_TABLE_OWNER_PID_LISTENER = 3;

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint state, localAddr, localPort, remoteAddr, remotePort, owningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order,
        int af, int tableClass, uint reserved);

    private static uint? ListenerPid(int port)
    {
        var size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
        var buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buf, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) != 0)
                return null;
            var count = Marshal.ReadInt32(buf);
            var rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();
            for (var i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(buf + 4 + i * rowSize);
                var rowPort = (int)(((row.localPort & 0xFF) << 8) | ((row.localPort >> 8) & 0xFF));
                // 0x0100007F is 127.0.0.1 in network order; 0 is any address.
                if (rowPort == port && (row.localAddr == 0x0100007F || row.localAddr == 0))
                    return row.owningPid;
            }
            return null;
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(IntPtr h, int flags, StringBuilder name, ref int size);

    private static string? ImagePath(uint pid)
    {
        var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            var len = sb.Capacity;
            return QueryFullProcessImageNameW(h, 0, sb, ref len) ? sb.ToString(0, len) : null;
        }
        finally { CloseHandle(h); }
    }
}
