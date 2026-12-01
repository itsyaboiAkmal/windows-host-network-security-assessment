# LinkedIn post draft

**Windows Host Network Exposure Assessment \| Nmap, Wireshark &
PowerShell**

I recently completed a hands-on mini-investigation into the network
services and firewall configuration of my own Windows workstation.

Rather than only learning Wireshark filters, I wanted to understand what
was actually listening on a host, how selected connections behaved at
packet level, and how to correlate packet evidence with Windows
processes and services.

**Tools used:** Nmap, Wireshark/Npcap, PowerShell, Windows Defender
Firewall and VMware virtual networking.

A few observations from the investigation:

-   An Nmap TCP Connect scan of localhost ports 1--1000 reported **4
    open, 1 filtered and 995 closed ports**.
-   Wireshark showed TCP handshakes for ports 135 (RPC) and 445 (SMB),
    which I correlated with Windows process and service information.
-   Ports 902 and 912 were traced to `vmware-authd.exe` / VMware
    Authorization Service. Local connectivity tests to both ports
    succeeded.
-   SMB configuration showed SMB1 disabled and SMB2/3 support enabled.
-   I captured repeated wildcard NBSTAT queries over UDP/137 on a VMware
    virtual interface and examined the lack of a corresponding response.
-   I reviewed effective Windows Firewall profiles and
    application-specific rules, paying attention to how profile,
    program, port and remote-address filters affect interpretation.

**My biggest takeaway:** an open port does not automatically mean a
vulnerability, and a local connection test does not prove remote
exposure. Understanding the service behind a port---and the firewall
context around it---is just as important as discovering the port itself.

This was a controlled assessment of my own workstation and virtual lab.
I did not scan third-party systems, perform exploitation, or establish
remote reachability from another host. I documented these limitations
rather than overstate the findings.

I'm continuing to build practical skills in network troubleshooting,
packet analysis and defensive security.

#Wireshark #Nmap #NetworkSecurity #Cybersecurity #ComputerNetworking
#PowerShell #WindowsSecurity #LearningByDoing
