// MITRE ATT&CK Technique Mapping
// Maps technique IDs to their names and descriptions

export interface MitreTechniqueInfo {
  id: string;
  name: string;
  description: string;
  tactic?: string;
}

export const MITRE_TECHNIQUES: Record<string, MitreTechniqueInfo> = {
  // Execution
  "T1059": {
    id: "T1059",
    name: "Command and Scripting Interpreter",
    description: "Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries.",
    tactic: "Execution"
  },
  "T1059.001": {
    id: "T1059.001",
    name: "PowerShell",
    description: "Adversaries may abuse PowerShell commands and scripts for execution.",
    tactic: "Execution"
  },
  "T1059.003": {
    id: "T1059.003",
    name: "Windows Command Shell",
    description: "Adversaries may abuse the Windows command shell for execution.",
    tactic: "Execution"
  },
  "T1059.004": {
    id: "T1059.004",
    name: "Unix Shell",
    description: "Adversaries may abuse Unix shell commands and scripts for execution.",
    tactic: "Execution"
  },
  "T1059.005": {
    id: "T1059.005",
    name: "Visual Basic",
    description: "Adversaries may abuse Visual Basic (VB) for execution.",
    tactic: "Execution"
  },
  "T1059.006": {
    id: "T1059.006",
    name: "Python",
    description: "Adversaries may abuse Python commands and scripts for execution.",
    tactic: "Execution"
  },
  "T1059.007": {
    id: "T1059.007",
    name: "JavaScript",
    description: "Adversaries may abuse JavaScript for execution.",
    tactic: "Execution"
  },
  
  // Persistence
  "T1053": {
    id: "T1053",
    name: "Scheduled Task/Job",
    description: "Adversaries may abuse task scheduling functionality to facilitate initial or recurring execution of malicious code.",
    tactic: "Persistence"
  },
  "T1547": {
    id: "T1547",
    name: "Boot or Logon Autostart Execution",
    description: "Adversaries may configure system settings to automatically execute a program during system boot or logon.",
    tactic: "Persistence"
  },
  "T1543": {
    id: "T1543",
    name: "Create or Modify System Process",
    description: "Adversaries may create or modify system-level processes to repeatedly execute malicious payloads.",
    tactic: "Persistence"
  },

  // Defense Evasion
  "T1027": {
    id: "T1027",
    name: "Obfuscated Files or Information",
    description: "Adversaries may attempt to make files or information difficult to discover or analyze by encrypting, encoding, or otherwise obfuscating.",
    tactic: "Defense Evasion"
  },
  "T1055": {
    id: "T1055",
    name: "Process Injection",
    description: "Adversaries may inject code into processes in order to evade process-based defenses or elevate privileges.",
    tactic: "Defense Evasion"
  },
  "T1140": {
    id: "T1140",
    name: "Deobfuscate/Decode Files or Information",
    description: "Adversaries may use obfuscated files or information to hide artifacts of an intrusion from analysis.",
    tactic: "Defense Evasion"
  },
  "T1036": {
    id: "T1036",
    name: "Masquerading",
    description: "Adversaries may attempt to manipulate features of their artifacts to make them appear legitimate or benign.",
    tactic: "Defense Evasion"
  },

  // Credential Access
  "T1003": {
    id: "T1003",
    name: "OS Credential Dumping",
    description: "Adversaries may attempt to dump credentials to obtain account login and credential material.",
    tactic: "Credential Access"
  },
  "T1555": {
    id: "T1555",
    name: "Credentials from Password Stores",
    description: "Adversaries may search for common password storage locations to obtain user credentials.",
    tactic: "Credential Access"
  },
  "T1056": {
    id: "T1056",
    name: "Input Capture",
    description: "Adversaries may use methods of capturing user input to obtain credentials or collect information.",
    tactic: "Credential Access"
  },

  // Discovery
  "T1082": {
    id: "T1082",
    name: "System Information Discovery",
    description: "Adversaries may attempt to get detailed information about the operating system and hardware.",
    tactic: "Discovery"
  },
  "T1083": {
    id: "T1083",
    name: "File and Directory Discovery",
    description: "Adversaries may enumerate files and directories or search in specific locations for desired information.",
    tactic: "Discovery"
  },
  "T1057": {
    id: "T1057",
    name: "Process Discovery",
    description: "Adversaries may attempt to get information about running processes on a system.",
    tactic: "Discovery"
  },

  // Collection
  "T1005": {
    id: "T1005",
    name: "Data from Local System",
    description: "Adversaries may search local system sources to find files of interest.",
    tactic: "Collection"
  },
  "T1025": {
    id: "T1025",
    name: "Data from Removable Media",
    description: "Adversaries may search connected removable media on computers for data of interest.",
    tactic: "Collection"
  },
  "T1074": {
    id: "T1074",
    name: "Data Staged",
    description: "Adversaries may stage collected data in a central location prior to exfiltration.",
    tactic: "Collection"
  },

  // Exfiltration
  "T1041": {
    id: "T1041",
    name: "Exfiltration Over C2 Channel",
    description: "Adversaries may steal data by exfiltrating it over an existing command and control channel.",
    tactic: "Exfiltration"
  },
  "T1052": {
    id: "T1052",
    name: "Exfiltration Over Physical Medium",
    description: "Adversaries may attempt to exfiltrate data via a physical medium, such as a removable drive.",
    tactic: "Exfiltration"
  },
  "T1567": {
    id: "T1567",
    name: "Exfiltration Over Web Service",
    description: "Adversaries may use an existing, legitimate external Web service to exfiltrate data.",
    tactic: "Exfiltration"
  },

  // Impact
  "T1486": {
    id: "T1486",
    name: "Data Encrypted for Impact",
    description: "Adversaries may encrypt data on target systems to interrupt availability to system and network resources.",
    tactic: "Impact"
  },
  "T1485": {
    id: "T1485",
    name: "Data Destruction",
    description: "Adversaries may destroy data and files on specific systems to interrupt availability.",
    tactic: "Impact"
  },
  "T1490": {
    id: "T1490",
    name: "Inhibit System Recovery",
    description: "Adversaries may delete or remove built-in data and turn off services designed to aid in system recovery.",
    tactic: "Impact"
  },

  // Initial Access
  "T1091": {
    id: "T1091",
    name: "Replication Through Removable Media",
    description: "Adversaries may move onto systems by copying malware to removable media and taking advantage of Autorun features.",
    tactic: "Initial Access"
  },
  "T1566": {
    id: "T1566",
    name: "Phishing",
    description: "Adversaries may send phishing messages to gain access to victim systems.",
    tactic: "Initial Access"
  },
};

export function getMitreTechniqueInfo(id: string): MitreTechniqueInfo | null {
  return MITRE_TECHNIQUES[id] || null;
}

export function getMitreTechniqueName(id: string): string {
  return MITRE_TECHNIQUES[id]?.name || id;
}

export function getMitreTechniqueDescription(id: string): string {
  return MITRE_TECHNIQUES[id]?.description || "No description available";
}
