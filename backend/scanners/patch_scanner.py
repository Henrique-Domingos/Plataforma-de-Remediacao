import subprocess
import json
import base64
from backend.models.vulnerability import PatchVulnerability
from backend.utils.logger import setup_logger

logger = setup_logger("PatchScanner")

class PatchScanner:
    def __init__(self, target_dc, username, password):
        self.target_dc = target_dc
        self.username = username
        self.password = password

    def scan(self):
        # Validação robusta logo no início
        if not all([self.target_dc, self.username, self.password]):
            logger.error("Abortado: Credenciais ou Target DC ausentes no PatchScanner.")
            return []

        logger.info(f"Starting missing security patch scan on target: {self.target_dc}")

        # Script PowerShell robusto. Nota: -MicrosoftUpdate pode falhar sem WSUS interno/Internet devido ao double-hop.
        # Usamos -IsInstalled:$false se o objetivo for apenas listar o que falta na cache local mitigando double-hop.
        ps_script = (
            f"$pw = ConvertTo-SecureString '{self.password}' -AsPlainText -Force; "
            f"$cred = New-Object System.Management.Automation.PSCredential('{self.username}', $pw); "
            f"Invoke-Command -ComputerName '{self.target_dc}' -Credential $cred -ScriptBlock {{ "
            "   Import-Module PSWindowsUpdate -ErrorAction SilentlyContinue; "
            "   $updates = Get-WUList -MicrosoftUpdate -ErrorAction SilentlyContinue; "
            "   if ($updates) { "
            "       $updates | Select-Object KB, Title, MsrcSeverity, Size | ConvertTo-Json -Compress -Depth 2 "
            "   } else { Write-Output '[]' } "
            "}"
        )

        # Codificação em Base64 (UTF-16LE) para evitar problemas de escape de caracteres no subprocess
        encoded_script = base64.b64encode(ps_script.encode('utf-16-le')).decode('utf-8')
        results = []
        try:
            logger.debug("Executing PSWindowsUpdate via WinRM EncodedCommand.")
            
            # Execução limpa sem passar dados interativos via stdin
            result = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded_script],
                capture_output=True,
                text=True,
                check=True,
                timeout=120 # Scans de patch podem demorar. Evita hangs infinitos.
            )
            
            output = result.stdout.strip()
            
            if not output or output == "null" or output == "[]":
                logger.info("No missing patches detected or system is up to date.")
                return []

            # Parsing seguro isolando apenas a estrutura JSON válida
            try:
                start_idx = output.find('[') if '[' in output else output.find('{')
                end_idx = output.rfind(']') + 1 if ']' in output else output.rfind('}') + 1
                
                if start_idx == -1 or end_idx == 0:
                    raise ValueError("JSON tokens not found in output.")
                    
                json_str = output[start_idx:end_idx]
                data = json.loads(json_str)
                patches = data if isinstance(data, list) else [data]
            except (ValueError, json.JSONDecodeError) as json_err:
                logger.error(f"Failed to parse PowerShell JSON output: {json_err}. Raw output: {output}")
                return []

            for p in patches:
                kb_id = str(p.get('KB') or '').strip()
                title = str(p.get('Title') or '').strip()
                raw_severity = str(p.get('MsrcSeverity') or '').lower()
                size = p.get('Size') or 0

                if not kb_id or kb_id.lower() == "none" or not title:
                    continue

                # Mapeamento de severidade
                if 'critical' in raw_severity:
                    severity = "Critical"
                elif 'important' in raw_severity or 'cumulative' in title.lower() or 'security' in title.lower():
                    severity = "High"
                elif 'moderate' in raw_severity:
                    severity = "Medium"
                else:
                    severity = "Low"

                kb_link = f"https://support.microsoft.com/help/{kb_id.replace('KB', '')}" if "2267602" not in kb_id else "https://www.microsoft.com/en-us/wdsi/defenderupdates"

                results.append(PatchVulnerability(
                    type="Missing Security Patch",
                    severity=severity,
                    description=title,
                    affected_object=self.target_dc,
                    kb_id=kb_id,
                    reference_url=kb_link,
                    remediation=f"Install {kb_id} via Dashboard.",
                    size_bytes=size
                ).to_dict())

            logger.info(f"Patch scan completed. Found {len(results)} missing updates.")
            return results

        except subprocess.CalledProcessError as e:
            logger.error(f"PowerShell subprocess error in PatchScanner (Exit Code {e.returncode}): {e.stderr}")
            return []
        except subprocess.TimeoutExpired:
            logger.error(f"Patch missing scan timed out on target: {self.target_dc}")
            return []
        except Exception as e:
            logger.error(f"General failure in PatchScanner: {e}", exc_info=True)
            return []