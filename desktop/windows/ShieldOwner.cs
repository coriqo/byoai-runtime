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

    /// Who listens on <port>. Every listener a connection to 127.0.0.1:<port> could
    /// reach counts (IPv4 127.x or any address, and every IPv6 listener on the port),
    /// and the answer is Shield only when every one of them is Shield's own program.
    public static Owner Check(int port)
    {
        var pids = ListenerPids(port);
        if (pids is null) return Owner.Other;          // table unreadable: don't trust
        if (pids.Count == 0) return Owner.Nobody;
        foreach (var pid in pids)
        {
            var path = ImagePath(pid);
            if (path == null || !string.Equals(Path.GetFullPath(path), Path.GetFullPath(ShieldExe),
                    StringComparison.OrdinalIgnoreCase))
                return Owner.Other;
        }
        return Owner.Shield;
    }

    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_LISTENER = 3;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order,
        int af, int tableClass, uint reserved);

    private static int NetPort(int raw) => ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF);

    /// PIDs of every listener on <port> that loopback traffic can reach; null on error.
    private static HashSet<uint>? ListenerPids(int port)
    {
        var pids = new HashSet<uint>();
        // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, pid.
        var ok4 = ReadTable(AF_INET, 24, row =>
        {
            var addr = (uint)Marshal.ReadInt32(row, 4);
            // Any address, or 127.0.0.0/8 (first byte 127 in network order).
            if (NetPort(Marshal.ReadInt32(row, 8)) == port && (addr == 0 || (addr & 0xFF) == 127))
                pids.Add((uint)Marshal.ReadInt32(row, 20));
        });
        // MIB_TCP6ROW_OWNER_PID: localAddr[16], scope, localPort, remoteAddr[16], scope,
        // remotePort, state, pid. Any IPv6 listener on the port counts (dual-stack sockets).
        var ok6 = ReadTable(AF_INET6, 56, row =>
        {
            if (NetPort(Marshal.ReadInt32(row, 20)) == port)
                pids.Add((uint)Marshal.ReadInt32(row, 52));
        });
        return ok4 && ok6 ? pids : null;
    }

    private static bool ReadTable(int af, int rowSize, Action<IntPtr> eachRow)
    {
        var size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, TCP_TABLE_OWNER_PID_LISTENER, 0);
        var buf = Marshal.AllocHGlobal(Math.Max(size, 4));
        try
        {
            if (GetExtendedTcpTable(buf, ref size, false, af, TCP_TABLE_OWNER_PID_LISTENER, 0) != 0)
                return false;
            var count = Marshal.ReadInt32(buf);
            for (var i = 0; i < count; i++) eachRow(buf + 4 + i * rowSize);
            return true;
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
