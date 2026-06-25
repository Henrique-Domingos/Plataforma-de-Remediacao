import subprocess
import os
import base64
from backend.models.base_remediator import BaseRemediator
from backend.utils.logger import setup_logger

logger = setup_logger("SecurityRemediator")

class SecurityRemediator(BaseRemediator):
    def fix(self, target, finding_data, creds):
        """
        Remove ficheiros GPP vulneráveis com tradução de caminho dinâmica.
        """
        finding_id = finding_data.get('id')
        raw_path = finding_data.get('affected_object') 
        domain_name = creds.get('domain')
        
        # 1
        full_physical_path = self._translate_path(raw_path, domain_name)
        logger.info(f"Containment: Removing {full_physical_path} on {target}")

        
        success_bk, bk_info = self.backup_mgr.backup_winrm_file(target, raw_path, finding_id, creds)
        if not success_bk:
            return False, f"Backup Failed ({bk_info})"

        
        laps_cmd = "Test-Path 'C:\\Program Files\\LAPS\\CSE\\Admpwd.dll', 'C:\\Windows\\System32\\Laps\\Laps.dll'"
        success_laps, laps_output = self._execute_ps_remotely(target, laps_cmd, creds)
        laps_detected = "True" in str(laps_output)

        ps_cmd = f"Remove-Item -Path '{full_physical_path}' -Force -ErrorAction Stop"
        success_fix, output = self._execute_ps_remotely(target, ps_cmd, creds)

        if success_fix:
            status = "LAPS OK" if laps_detected else "WARNING: LAPS MISSING"
            return True, f"GPP file removed: {status}"
        return False, f"Failure while removing: {output}"

    def rollback(self, target, backup_file, creds):
        """
        Restaura o ficheiro garantindo integridade de encoding (BOM UTF-8).
        """
        local_bak_path = os.path.join(self.backup_mgr.backup_root, backup_file)
        domain_name = creds.get('domain')
        
        if not os.path.exists(local_bak_path):
            return False, "Error: Backup not found."

        try:
            content_bytes = None
            with open(local_bak_path, 'rb') as f:
                content_bytes = f.read()

            original_rel_path = self._extract_path_from_backup_name(backup_file)
            dest_path = self._translate_path(original_rel_path, domain_name)
            b64_content = base64.b64encode(content_bytes).decode('utf-8')

            ps_cmd = f"""
            $path = "{dest_path}"
            $dir = Split-Path $path
            if (!(Test-Path $dir)) {{ New-Item -ItemType Directory -Path $dir -Force }}
            
            $bytes = [System.Convert]::FromBase64String("{b64_content}")
            [System.IO.File]::WriteAllBytes($path, $bytes)
            """

            logger.info(f"Restaurando integridade binária de {dest_path} em {target}")
            success, output = self._execute_ps_remotely(target, ps_cmd, creds)
            
            return (True, f"ROLLBACK COMPLETED: File placed on {dest_path}") if success else (False, output)

        except Exception as e:
            logger.error(f"Rollback Failure: {e}")
            return False, str(e)

    

    def _translate_path(self, raw_path, domain_name):
        """Converte caminhos de rede/UNC para caminhos físicos do Windows Server."""
        clean_path = raw_path.replace("/", "\\")
        
        prefix = f"{domain_name}\\"
        if clean_path.startswith(prefix):
            clean_path = clean_path[len(prefix):]
            
        return f"C:\\Windows\\SYSVOL\\domain\\{clean_path}"

    def _extract_path_from_backup_name(self, filename):
        """Extrai o caminho relativo a partir do nome do ficheiro de backup."""
        # Ex: WINRM_Registry_SMB_Policies_Groups.xml_ID -> Policies\\Groups.xml
        parts = filename.split('_')
        for i, part in enumerate(parts):
            if "Policies" in part:
                path_parts = parts[i:-1]
                return "\\".join(path_parts).replace(".xml", ".xml") # Ajuste fino se necessário
        return "Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}\\MACHINE\\Preferences\\Groups\\Groups.xml"

    def _execute_ps_remotely(self, target, command, creds):
        """Executor WinRM robusto."""
        user = creds.get('user')
        pwd = creds.get('pwd')
        
        ps_script = f"""
        $pw = ConvertTo-SecureString "{pwd}" -AsPlainText -Force
        $cred = New-Object System.Management.Automation.PSCredential("{user}", $pw)
        Invoke-Command -ComputerName "{target}" -Credential $cred -ScriptBlock {{
            {command}
        }}
        """
        try:
            result = subprocess.run(["powershell", "-Command", ps_script], capture_output=True, text=True, timeout=60)
            return (result.returncode == 0, result.stdout.strip() if result.returncode == 0 else result.stderr.strip())
        except Exception as e:
            return False, str(e)