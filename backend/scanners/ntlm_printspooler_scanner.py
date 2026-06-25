import subprocess
from backend.models.vulnerability import ADMisconfiguration
from backend.utils.logger import setup_logger

logger = setup_logger("WinRMSecurityScanner")

class WinRMSecurityScanner:
    def __init__(self, target_dc, username, password):
        self.target_dc = target_dc
        self.username = username
        self.password = password

    def scan(self):
        if not self.target_dc:
            logger.warning("No target DC provided for WinRMSecurityScanner.")
            return []

        logger.info(f"Auditing Print Spooler and NTLMv1 on: {self.target_dc}")

        # Atualizámos o script para devolver flags diferentes consoante a gravidade
        ps_script = (
            f"$pw = ConvertTo-SecureString '{self.password}' -AsPlainText -Force; "
            f"$cred = New-Object System.Management.Automation.PSCredential('{self.username}', $pw); "
            f"Invoke-Command -ComputerName {self.target_dc} -Credential $cred -ScriptBlock {{ "
            f"  $out = @(); "
            f"  $ntlm = (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name 'LmCompatibilityLevel' -ErrorAction SilentlyContinue).LmCompatibilityLevel; "
            f"  if ($null -eq $ntlm -or $ntlm -le 2) {{ $out += 'NTLM_CRITICAL' }} "
            f"  elseif ($ntlm -le 4) {{ $out += 'NTLM_MEDIUM' }}; "
            f"  $spooler = Get-Service -Name Spooler -ErrorAction SilentlyContinue; "
            f"  if ($spooler -and $spooler.Status -eq 'Running') {{ $out += 'VULN_SPOOLER' }}; "
            f"  $out -join '|' "
            f"}}"
        )
        
        results = []
        try:
            logger.debug("Executing PowerShell security check via WinRM.")
            result = subprocess.run(["powershell", "-Command", "-"], input=ps_script, capture_output=True, text=True, check=True)
            output = result.stdout.strip()
            
            # --- Lógica NTLM CRITICAL (0, 1, 2 ou Null) ---
            if "NTLM_CRITICAL" in output:
                logger.info(f"VULN CRITICAL: NTLMv1/LM enabled on {self.target_dc}")
                results.append(ADMisconfiguration(
                    type="NTLMv1 Authentication Allowed", 
                    severity="Critical",
                    description="The DC allows obsolete NTLMv1 and LM authentication.",
                    affected_object=self.target_dc,
                    details="LmCompatibilityLevel is <= 2. Hashes can be easily intercepted and cracked."
                ).to_dict())

            # --- Lógica NTLM MEDIUM (3 ou 4) ---
            elif "NTLM_MEDIUM" in output:
                logger.info(f"VULN MEDIUM: Weak NTLMv2 configuration on {self.target_dc}")
                results.append(ADMisconfiguration(
                    type="Weak NTLMv2 Configuration", 
                    severity="Medium",
                    description="The DC supports NTLMv2 but is not forced to Level 5 (Refuse NTLMv1).",
                    affected_object=self.target_dc,
                    details="LmCompatibilityLevel is 3 or 4. The server is still susceptible to downgrade attacks."
                ).to_dict())

            # --- Lógica Print Spooler ---
            if "VULN_SPOOLER" in output:
                logger.info(f"VULN: Print Spooler running on DC {self.target_dc}")
                results.append(ADMisconfiguration(
                    type="Print Spooler Running on DC", 
                    severity="High",
                    description="The Print Spooler service is active on the Domain Controller.",
                    affected_object=self.target_dc,
                    details="Vulnerable to PrintNightmare (CVE-2021-34527) and NTLM relay attacks."
                ).to_dict())

        except Exception as e:
            logger.error(f"WinRM security scan error on {self.target_dc}: {e}")
            
        return results