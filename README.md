# Operating a SOC Workstation (CySA+)

**Context:** CompTIA CySA+ orientation lab in a simulator (Cert Master).
You take the role of a security analyst at a small company with no dedicated
SOC, working from a workstation that brings together the basic monitoring and
incident management tools.

**Domain:** Security Operations (monitoring, triage, and alert analysis)

## What I practiced
- Navigating the simulator environment and switching between VMs.
- Alert triage in an incident manager (DFIR-IRIS): reviewing high-severity
  alerts, merging them into a case, and analyzing their content.
- Investigating the same alert in the SIEM (Wazuh) using Threat Hunting,
  filtering by severity level and reviewing event details.
- Closing the case with the correct classification.
- Mapping the network topology: DNS, internal router (VyOS), and firewall (OPNsense).

## Alert investigation
1. The incident manager showed level 15 alerts for an executable created in a
   folder commonly used by malware, mapped to MITRE technique T1105
   (Ingress Tool Transfer).
2. In the SIEM, I filtered high-level events and reviewed the event fields:
   - `rule.description` and `rule.groups`: confirmed the detection came from
     Sysmon and showed the correlation with MITRE ATT&CK tactics and techniques.
   - `data.win.eventdata.targetFilename`: the file was a temporary PowerShell
     script (`PSScriptPolicyTest*.ps1`).
3. **Conclusion:** false positive. PowerShell creates this temporary file when
   checking its execution policy, so it does not indicate malicious activity.
   The rule fired because of the location (Temp folder), not the behavior.

## Case closure
I classified the alert as a false positive with informational severity by
updating the case state in the incident manager.

## Network reconnaissance
- It is a Windows domain network. The domain controller handles authentication
  and also provides DNS, DHCP, and certificate services.
- Subnets are separated by risk level: servers and the administration host
  (most critical), clients (lower risk), a border zone, and a screened zone
  where the web server sits.
- The administration host, although a client, is treated as a high-risk asset
  because it manages other systems.
- The firewall forwards only web, SSH, and mail traffic from the outside.

## Lessons learned
- A high severity level does not mean a real incident: validate the context
  (process, user, file, and path) before escalating.
- Documenting why something is a false positive helps tune rules and reduce noise.
- Knowing the topology helps with prioritization: an alert on a critical
  server is not the same as one on a client machine.

## How I would apply this in a real SOC
For a similar alert, I would check the parent process, user, and path, search
for the same pattern on other hosts, and, if benign, propose a documented
exception in the rule instead of just closing the alert.

> Personal study documentation. Does not include vendor content.
