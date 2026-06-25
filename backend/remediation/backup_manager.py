import os
import json
import time
import subprocess
from backend.utils.logger import setup_logger
from ms_active_directory import ADDomain

logger = setup_logger("BackupManager")

class BackupManager:
    def __init__(self):
        self.backup_root = os.path.join("results", "backups")
        os.makedirs(self.backup_root, exist_ok=True)

    def _generate_path(self, prefix, finding_id, extension="json"):
        """Gera um nome de ficheiro único com timestamp."""
        timestamp = time.strftime("%Y%m%d-%H%M%S")
        safe_id = str(finding_id).replace("\\", "_").replace("/", "_").replace(":", "_")
        return os.path.join(self.backup_root, f"{prefix}_{safe_id}_{timestamp}.{extension}")

    def backup_ad_object(self, target, finding_id, creds):
        """
        Extrai atributos críticos de um objeto do AD (User/Computer) via LDAP.
        Preserva as configurações base antes de modificações no UserAccountControl ou Grupos.
        """
        user = creds.get('user')
        pwd = creds.get('pwd')
        domain_name = creds.get('domain')

        backup_path = self._generate_path(f"AD_OBJ_{target}", finding_id)
        
        try:
            domain = ADDomain(domain_name)
            upn = f"{user}@{domain_name}" if "@" not in user else user
            session = domain.create_session_as_user(upn, pwd)
            
            attrs = [
                'sAMAccountName', 'userAccountControl', 'servicePrincipalName',
                'description', 'adminCount', 'memberOf', 'objectSid',
                'pwdLastSet', 'lastLogonTimestamp', 'primaryGroupID', 'cn'
            ]

            ad_obj = session.find_user_by_sam_name(target, attrs)
            if not ad_obj:
                target_comp = target if target.endswith('$') else f"{target}$"
                ad_obj = session.find_computer_by_sam_name(target_comp, attrs)
                
            if not ad_obj:
                logger.warning(f"Backup Warning: Object {target} not found in directory.")
                return False, "Object not found"

            safe_attributes = {attr: str(ad_obj.get(attr)) for attr in attrs if ad_obj.get(attr) is not None}
            
            with open(backup_path, "w", encoding="utf-8") as f:
                json.dump(safe_attributes, f, indent=4, ensure_ascii=False)
                
            logger.info(f"Safety backup created for AD Object: {backup_path}")
            return True, backup_path
            
        except Exception as e:
            logger.error(f"Error in AD Object backup: {e}")
            return False, str(e)

    def backup_winrm_config(self, target, service_name, finding_id, creds):
        """Captura o estado de configurações de sistema via WinRM."""
        user, pwd, domain = creds.get('user'), creds.get('pwd'), creds.get('domain')
        upn = f"{user}@{domain}" if "@" not in user else user

        backup_path = self._generate_path(f"WINRM_{service_name}", finding_id)
        ps_get_command = ""
        
        if "Spooler" in service_name:
            ps_get_command = "Get-Service Spooler -ErrorAction SilentlyContinue | Select-Object Name, Status, StartType | ConvertTo-Json"
        
        elif "SMB" in service_name or "NTLM" in service_name:
            ps_get_command = """
            $lsa = Get-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Lsa' -Name 'LmCompatibilityLevel' -ErrorAction SilentlyContinue
            $msv = Get-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Lsa\\MSV1_0' -Name 'NtlmMinServerSec' -ErrorAction SilentlyContinue
            $smb = Get-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Services\\LanmanServer\\Parameters' -Name 'requiresecuritysignature' -ErrorAction SilentlyContinue
            @{ 
                LmCompatibilityLevel     = if($lsa) { $lsa.LmCompatibilityLevel } else { "NotSet" };
                NtlmMinServerSec         = if($msv) { $msv.NtlmMinServerSec } else { "NotSet" };
                RequireSecuritySignature = if($smb) { $smb.requiresecuritysignature } else { "NotSet" }
            } | ConvertTo-Json
            """

        elif service_name == "AD_Domain_Quota":
            ps_get_command = """
            Import-Module ActiveDirectory
            $dn = (Get-ADDomain).DistinguishedName
            $obj = Get-ADObject -Identity $dn -Properties "ms-DS-MachineAccountQuota"
            $val = $obj."ms-DS-MachineAccountQuota"
            if ($null -eq $val) { $val = 0 }
            @{ "ms-DS-MachineAccountQuota" = [int]$val } | ConvertTo-Json
            """
            
        elif service_name == "DomainRoot_ACL":
            ps_get_command = "Import-Module ActiveDirectory; (Get-Acl -Path ('AD:\\' + (Get-ADDomain).DistinguishedName)).Sddl"
            
        elif service_name == "Domain_Policy":
            ps_get_command = """
            Import-Module ActiveDirectory
            $p = Get-ADDefaultDomainPasswordPolicy
            @{
                MinPasswordLength = $p.MinPasswordLength;
                LockoutThreshold = $p.LockoutThreshold;
                LockoutDurationMins = if ($p.LockoutDuration) { $p.LockoutDuration.TotalMinutes } else { 0 };
                LockoutObservationWindowMins = if ($p.LockoutObservationWindow) { $p.LockoutObservationWindow.TotalMinutes } else { 0 }
            } | ConvertTo-Json
            """
        
        elif "LDAP" in service_name:
            ps_get_command = """
            $path = 'HKLM:\\System\\CurrentControlSet\\Services\\NTDS\\Parameters'
            $ldap = Get-ItemProperty -Path $path -Name 'LdapEnforceChannelBinding' -ErrorAction SilentlyContinue
            @{ 
                LdapEnforceChannelBinding = if($ldap) { $ldap.LdapEnforceChannelBinding } else { "NotSet" }
            } | ConvertTo-Json
            """
            
        else:
            ps_get_command = f"Write-Output 'Generic for {service_name}'"

        ps_script = f"""
        $password = ConvertTo-SecureString "{pwd}" -AsPlainText -Force
        $cred = New-Object System.Management.Automation.PSCredential("{upn}", $password)
        Invoke-Command -ComputerName "{target}" -Credential $cred -ScriptBlock {{ {ps_get_command} }}
        """

        try:
            result = subprocess.run(["powershell", "-Command", ps_script], capture_output=True, text=True, timeout=45)
            state_data = result.stdout.strip()
            
            with open(backup_path, "w", encoding="utf-8") as f:
                if result.returncode == 0 and state_data:
                    f.write(state_data)
                    logger.info(f"Safety backup created for {service_name}: {backup_path}")
                    return True, backup_path
                else:
                    err = result.stderr.strip()
                    f.write(f'{{"error": "Extraction failed", "details": "{err}"}}')
                    return False, err
        except Exception as e:
            return False, str(e)

    def backup_winrm_file(self, target, remote_path, finding_id, creds):
        """Backup de ficheiros físicos (XMLs de GPP ou Scripts) via WinRM a partir da SYSVOL."""
        user, pwd, domain = creds.get('user'), creds.get('pwd'), creds.get('domain')
        upn = f"{user}@{domain}" if "@" not in user else user

        filename = remote_path.split("\\")[-1] if "\\" in remote_path else "sysvol_file"
        backup_path = self._generate_path(f"FILE_{filename}", finding_id, "bak")
        
        ps_script = f"""
        $password = ConvertTo-SecureString "{pwd}" -AsPlainText -Force
        $cred = New-Object System.Management.Automation.PSCredential("{upn}", $password)
        Invoke-Command -ComputerName "{target}" -Credential $cred -ScriptBlock {{
            $targetFile = "\\\\{target}\\SYSVOL\\{remote_path}"
            if (Test-Path $targetFile) {{ Get-Content $targetFile -Raw }} 
            else {{ Write-Output "ERRO_FILE_NOT_FOUND" }}
        }}
        """
        try:
            result = subprocess.run(["powershell", "-Command", ps_script], capture_output=True, text=True, timeout=30)
            output = result.stdout.strip()
            
            if result.returncode == 0 and output and "ERRO_FILE_NOT_FOUND" not in output:
                with open(backup_path, "w", encoding="utf-8") as f:
                    f.write(output)
                return True, backup_path
            return False, "File not found or empty"
        except Exception as e:
            return False, str(e)

    def save_patch_state(self, target, kb_id, finding_id, ps_script, creds):
        """Guarda o estado das atualizações no servidor (agora remoto via WinRM)."""
        user, pwd, domain = creds.get('user'), creds.get('pwd'), creds.get('domain')
        upn = f"{user}@{domain}" if "@" not in user else user

        backup_path = self._generate_path(f"PATCH_STATE_{kb_id}_{target}", finding_id, "bk")
        
        winrm_script = f"""
        $password = ConvertTo-SecureString "{pwd}" -AsPlainText -Force
        $cred = New-Object System.Management.Automation.PSCredential("{upn}", $password)
        Invoke-Command -ComputerName "{target}" -Credential $cred -ScriptBlock {{
            {ps_script}
        }}
        """
        try:
            result = subprocess.run(["powershell", "-Command", winrm_script], capture_output=True, text=True, timeout=60)
            with open(backup_path, "w", encoding="utf-8") as f:
                f.write(result.stdout.strip())
            return True, backup_path
        except Exception as e:
            return False, str(e)