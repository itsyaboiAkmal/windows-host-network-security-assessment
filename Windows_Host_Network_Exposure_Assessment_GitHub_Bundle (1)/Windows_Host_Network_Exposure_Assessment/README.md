# Windows Host Network Exposure & Security Assessment

**Tools:** Nmap · Wireshark · PowerShell · Windows Defender Firewall\
**Assessment date:** 1 December 2026\
**Scope:** Self-owned Windows workstation, localhost TCP scan, and
VMware virtual networking

## Project overview

This mini-project documents a controlled assessment of network services
and firewall configuration on a Windows workstation. The investigation
combined Nmap port discovery, Wireshark packet analysis, PowerShell
endpoint/process inspection, Windows service checks, SMB configuration
review, NetBIOS observations, and Windows Defender Firewall policy
inspection.

The objective was to understand what was listening locally, associate
ports with processes and services, observe protocol behaviour, and
assess what the collected evidence could---and could not---say about
network exposure.

> **Scope limitation:** The Nmap scan targeted `127.0.0.1` only. Local
> loopback connectivity tests were also performed. No second host was
> available, so remote reachability from another device was not tested.
> This project does not claim that the identified services were remotely
> accessible or exploitable.

## Objectives

-   Identify TCP services listening on the Windows host.
-   Examine TCP connection behaviour for selected ports in Wireshark.
-   Correlate listening ports with Windows processes and services.
-   Review SMB server protocol configuration.
-   Observe NetBIOS Name Service (NBNS) traffic on a VMware virtual
    interface.
-   Review effective Windows Firewall profiles and relevant application
    rules.
-   Document security implications without treating an open port as a
    vulnerability by default.

## Lab environment

-   Windows workstation
-   Nmap 7.99
-   Wireshark with Npcap
-   Windows PowerShell
-   VMware Workstation virtual adapters (VMnet1 and VMnet8)
-   Target for the TCP scan: `127.0.0.1`
-   Scan command: `nmap -sT -Pn -p 1-1000 127.0.0.1`

Private interface addresses and machine-specific identifiers have been
redacted from the public evidence images.

## Methodology

1.  Captured loopback traffic in Wireshark.
2.  Ran a TCP Connect scan against localhost on ports 1--1000.
3.  Used display filters such as `tcp.port == 135`, `tcp.port == 445`,
    and `udp.port == 137`.
4.  Used `netstat`, `Get-NetTCPConnection`, `Get-NetUDPEndpoint`,
    `tasklist`, and CIM/WMI service queries to identify local listeners
    and owning processes.
5.  Checked SMB server settings using `Get-SmbServerConfiguration`.
6.  Inspected NetBIOS adapter settings and NBNS query traffic.
7.  Reviewed effective Windows Firewall profiles and selected inbound
    rules.
8.  Ran local `Test-NetConnection` checks for TCP ports 902 and 912.

## Key findings

### 1. Local TCP scan

The Nmap scan reported:

  Result                 Count
  -------------------- -------
  Open TCP ports             4
  Filtered TCP ports         1
  Closed TCP ports         995
  Total scanned          1,000

  --------------------------------------------------------------------------------
  Port              Nmap state        Nmap service      Follow-up identification
                                      label             
  ----------------- ----------------- ----------------- --------------------------
  135/tcp           Open              msrpc             `svchost.exe` PID 1784;
                                                        services `RpcEptMapper`
                                                        and `RpcSs`

  137/tcp           Filtered          netbios-ns        This was a **TCP** result;
                                                        UDP/137 was investigated
                                                        separately

  445/tcp           Open              microsoft-ds      PID 4 (`System`) was
                                                        listening; `LanmanServer`
                                                        was running

  902/tcp           Open              iss-realsecure    `vmware-authd.exe` PID
                                                        1332;
                                                        `VMAuthorizationService`

  912/tcp           Open              apex-mesh         `vmware-authd.exe` PID
                                                        1332;
                                                        `VMAuthorizationService`
  --------------------------------------------------------------------------------

Nmap's service names are port/service-database labels. The
process/service correlation provided the stronger application
identification for ports 902 and 912.

### 2. TCP/135 --- Windows RPC

Wireshark showed a TCP SYN, SYN-ACK, and ACK exchange, followed by a
client-side RST, ACK. Windows inspection showed port 135 listening under
PID 1784 (`svchost.exe`), hosting `RpcEptMapper` and `RpcSs`.

**Interpretation:** The local RPC Endpoint Mapper service accepted a TCP
connection during the scan. This is a normal Windows networking
component; the finding is not, by itself, a vulnerability.

### 3. TCP/445 --- SMB

Wireshark showed a TCP three-way handshake and a subsequent client-side
RST, ACK. `netstat` showed TCP/445 listening under PID 4 (`System`). The
`LanmanServer` service was running.

PowerShell reported: - `EnableSMB1Protocol = False` -
`EnableSMB2Protocol = True`

The SMB2 setting enables SMB2/SMB3 protocol support. The capture
documented the TCP handshake; it did **not** document an SMB negotiation
or file-sharing session.

**Interpretation:** SMB server functionality was active and SMB1 was
disabled. The test did not establish remote SMB accessibility.

### 4. TCP/902 and TCP/912 --- VMware Authorization Service

Both ports were listening on `0.0.0.0` under PID 1332
(`vmware-authd.exe`). Windows service inspection identified
`VMAuthorizationService` / VMware Authorization Service, in the Running
state with Automatic startup.

`Test-NetConnection` to `127.0.0.1` on ports 902 and 912 returned
`TcpTestSucceeded = True`.

**Interpretation:** Both services accepted local TCP connections.
Binding to `0.0.0.0` indicates a wildcard IPv4 listener across local
interfaces; it does not prove that remote hosts can reach the service.

### 5. UDP/137 --- NetBIOS Name Service

PowerShell identified UDP/137 endpoints on the Wi-Fi and VMware
VMnet1/VMnet8 interface addresses, owned by PID 4 (`System`). The TCP/IP
NetBIOS Helper service (`lmhosts`) was running.

The adapter configuration query returned `TcpipNetbiosOptions = 0` for
the three adapters, meaning the setting was DHCP-controlled.
`ipconfig /all` showed NetBIOS over TCP/IP enabled on VMnet1 and VMnet8;
the Wi-Fi portion of that output was not captured in the supplied
evidence.

Wireshark captured three 92-byte NBNS wildcard NBSTAT queries from the
VMnet1 host interface to the VMware VMnet1 DHCP-server address, using
UDP source and destination port 137. No corresponding response was
visible in the capture. `nbtstat -A` against that destination returned
`Host not found`.

**Interpretation:** The host generated NBSTAT queries, but no response
was observed from the selected VMware DHCP-server address. This does not
establish that UDP/137 was blocked, vulnerable, or reachable by other
hosts.

### 6. Windows Defender Firewall

The effective firewall profile query showed: - Domain, Private, and
Public profiles enabled. - Default inbound action: Block. - Default
outbound action: Allow.

Two VMware Authorization Service inbound Allow rules were identified: -
Private profile, remote address `LocalSubnet`. - Domain profile, remote
address `Any`.

The active Wi-Fi connection was classified as Public. No VMware-specific
Public-profile rule was identified in the inspected rules.

Additional Public-profile application rules were present for software
such as GNS3 and QEMU. Some Windows application-capability rules
displayed broad `Any` filters; their semantics and effective matching
conditions are application/package-specific. They were not treated as
proof of unrestricted access to VMware ports.

**Interpretation:** The firewall baseline uses default inbound blocking.
VMware's identified application rules cover Private and Domain profiles,
not the active Public Wi-Fi profile. However, because no second host was
available and the complete effective rule evaluation was not tested with
remote traffic, remote reachability remains unverified.

## Security recommendations

1.  Keep SMB1 disabled unless a documented legacy requirement exists.
2.  Retain Windows Firewall enabled with a default inbound-block policy.
3.  Review whether GNS3/QEMU inbound Public-profile exceptions are
    necessary; restrict them to the required profiles, interfaces,
    ports, and trusted source networks where practical.
4.  Keep VMware Authorization Service access limited to the network
    profiles and remote addresses required for the lab.
5.  Review NetBIOS use on each adapter; disable it only where it is not
    required and after considering VMware lab dependencies.
6.  Re-test exposure from a separate, authorised host or an isolated
    VMware guest before making claims about remote accessibility.
7.  Preserve packet captures and command output with private addresses,
    usernames, hostnames, and other identifiers redacted before
    publication.

## Limitations

-   The TCP scan and local connectivity checks targeted the same host.
-   No remote host test was performed.
-   The NBNS capture showed outbound queries but no response from the
    selected VMware DHCP-server address.
-   The TCP/445 capture showed a handshake, not an SMB protocol
    negotiation.
-   No vulnerability exploitation, credential testing, or intrusive
    testing was performed.
-   Firewall rule inspection is a configuration review, not a complete
    proof of packet-level allow/deny behaviour for every interface and
    traffic path.

## Reproducible commands

``` powershell
# Local TCP scan (run from Command Prompt)
nmap -sT -Pn -p 1-1000 127.0.0.1

# Identify TCP listeners
netstat -ano | findstr ":135"
netstat -ano | findstr ":445"

# Identify the process hosting RPC Endpoint Mapper
tasklist /svc /FI "PID eq 1784"

# Check SMB server configuration
Get-SmbServerConfiguration |
  Select-Object EnableSMB1Protocol, EnableSMB2Protocol

# Check UDP/137 endpoints
Get-NetUDPEndpoint -LocalPort 137 |
  Format-Table LocalAddress, LocalPort, OwningProcess

# Identify VMware listeners
Get-NetTCPConnection -State Listen -LocalPort 902,912

# Test local connectivity only
Test-NetConnection 127.0.0.1 -Port 902
Test-NetConnection 127.0.0.1 -Port 912

# Review effective firewall profiles
Get-NetFirewallProfile -PolicyStore ActiveStore |
  Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction
```

## Evidence index

The `Evidence/` folder contains selected, redacted screenshots: -
`01_nmap_localhost_scan.png` --- Nmap localhost scan result. -
`02_wireshark_tcp135_rpc.png` --- TCP/135 packet sequence. -
`03_wireshark_tcp445_smb.png` --- TCP/445 packet sequence. -
`04_smb_protocol_configuration.png` --- SMB1/SMB2 configuration. -
`05_vmware_listening_ports.png` --- VMware listeners on TCP/902 and
TCP/912. - `06_wireshark_nbns_redacted.png` --- NBNS query capture with
addresses redacted. - `07_effective_firewall_profiles.png` --- effective
firewall profile policy. - `08_vmware_service_identification.png` ---
VMware Authorization Service details.

## Ethical scope

All tests were conducted on the author's own Windows workstation and
VMware virtual networking environment. The project is intended for
defensive learning and portfolio demonstration. No third-party systems
were scanned.
