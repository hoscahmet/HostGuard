using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;

namespace HostGuard.Core.Native
{
    /// <summary>Reads the TCP/UDP tables with owning process IDs (like netstat -ano).</summary>
    public static class IpTables
    {
        private const int AF_INET = 2;
        private const int AF_INET6 = 23;
        private const int TCP_TABLE_OWNER_PID_ALL = 5;
        private const int UDP_TABLE_OWNER_PID = 1;

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedUdpTable(IntPtr pUdpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);

        private static readonly string[] TcpStates =
        {
            "UNKNOWN", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "FIN_WAIT1",
            "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB"
        };

        public static List<ConnectionInfo> GetAll()
        {
            var list = new List<ConnectionInfo>();
            ReadTcp(AF_INET, list);
            ReadTcp(AF_INET6, list);
            ReadUdp(AF_INET, list);
            ReadUdp(AF_INET6, list);
            return list;
        }

        private static int Port(uint raw) => (int)(((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF));

        private static IntPtr Fetch(bool tcp, int af, out int size)
        {
            size = 0;
            uint rc = tcp ? GetExtendedTcpTable(IntPtr.Zero, ref size, true, af, TCP_TABLE_OWNER_PID_ALL, 0)
                          : GetExtendedUdpTable(IntPtr.Zero, ref size, true, af, UDP_TABLE_OWNER_PID, 0);
            for (int attempt = 0; attempt < 5; attempt++)
            {
                size += 4096;
                IntPtr buf = Marshal.AllocHGlobal(size);
                rc = tcp ? GetExtendedTcpTable(buf, ref size, true, af, TCP_TABLE_OWNER_PID_ALL, 0)
                         : GetExtendedUdpTable(buf, ref size, true, af, UDP_TABLE_OWNER_PID, 0);
                if (rc == 0) return buf;
                Marshal.FreeHGlobal(buf);
                if (rc != 122) break; // ERROR_INSUFFICIENT_BUFFER
            }
            return IntPtr.Zero;
        }

        private static IPAddress V6(IntPtr p, int offset, uint scope)
        {
            var b = new byte[16];
            Marshal.Copy(p + offset, b, 0, 16);
            return new IPAddress(b, scope);
        }

        private static void ReadTcp(int af, List<ConnectionInfo> list)
        {
            IntPtr buf = Fetch(true, af, out _);
            if (buf == IntPtr.Zero) return;
            try
            {
                int count = Marshal.ReadInt32(buf);
                IntPtr row = buf + 4;
                int rowSize = af == AF_INET ? 24 : 56;
                for (int i = 0; i < count; i++, row += rowSize)
                {
                    if (af == AF_INET)
                    {
                        uint state = (uint)Marshal.ReadInt32(row);
                        var la = new IPAddress((uint)Marshal.ReadInt32(row + 4));
                        int lp = Port((uint)Marshal.ReadInt32(row + 8));
                        var ra = new IPAddress((uint)Marshal.ReadInt32(row + 12));
                        int rp = Port((uint)Marshal.ReadInt32(row + 16));
                        int pid = Marshal.ReadInt32(row + 20);
                        list.Add(new ConnectionInfo
                        {
                            Protocol = "TCP", LocalAddress = la.ToString(), LocalPort = lp,
                            RemoteAddress = ra.ToString(), RemotePort = rp, Pid = pid,
                            State = state < TcpStates.Length ? TcpStates[state] : state.ToString()
                        });
                    }
                    else
                    {
                        var la = V6(row, 0, (uint)Marshal.ReadInt32(row + 16));
                        int lp = Port((uint)Marshal.ReadInt32(row + 20));
                        var ra = V6(row, 24, (uint)Marshal.ReadInt32(row + 40));
                        int rp = Port((uint)Marshal.ReadInt32(row + 44));
                        uint state = (uint)Marshal.ReadInt32(row + 48);
                        int pid = Marshal.ReadInt32(row + 52);
                        list.Add(new ConnectionInfo
                        {
                            Protocol = "TCPv6", LocalAddress = la.ToString(), LocalPort = lp,
                            RemoteAddress = ra.ToString(), RemotePort = rp, Pid = pid,
                            State = state < TcpStates.Length ? TcpStates[state] : state.ToString()
                        });
                    }
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        private static void ReadUdp(int af, List<ConnectionInfo> list)
        {
            IntPtr buf = Fetch(false, af, out _);
            if (buf == IntPtr.Zero) return;
            try
            {
                int count = Marshal.ReadInt32(buf);
                IntPtr row = buf + 4;
                int rowSize = af == AF_INET ? 12 : 28;
                for (int i = 0; i < count; i++, row += rowSize)
                {
                    string la; int lp, pid;
                    if (af == AF_INET)
                    {
                        la = new IPAddress((uint)Marshal.ReadInt32(row)).ToString();
                        lp = Port((uint)Marshal.ReadInt32(row + 4));
                        pid = Marshal.ReadInt32(row + 8);
                    }
                    else
                    {
                        la = V6(row, 0, (uint)Marshal.ReadInt32(row + 16)).ToString();
                        lp = Port((uint)Marshal.ReadInt32(row + 20));
                        pid = Marshal.ReadInt32(row + 24);
                    }
                    list.Add(new ConnectionInfo
                    {
                        Protocol = af == AF_INET ? "UDP" : "UDPv6", LocalAddress = la, LocalPort = lp,
                        RemoteAddress = "*", RemotePort = 0, Pid = pid, State = "LISTEN"
                    });
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        /// <summary>True if the address is a public (internet) address.</summary>
        public static bool IsExternal(string address)
        {
            if (!IPAddress.TryParse(address, out var ip)) return false;
            if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return false;
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            {
                if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast) return false;
                var b6 = ip.GetAddressBytes();
                if ((b6[0] & 0xFE) == 0xFC) return false; // unique local fc00::/7
                return true;
            }
            var b = ip.GetAddressBytes();
            if (b[0] == 10) return false;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return false;
            if (b[0] == 192 && b[1] == 168) return false;
            if (b[0] == 169 && b[1] == 254) return false;
            if (b[0] == 127 || b[0] == 0) return false;
            if (b[0] >= 224) return false; // multicast / reserved
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return false; // CGNAT
            return true;
        }
    }
}
