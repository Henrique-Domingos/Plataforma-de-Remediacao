from backend.models.base_remediator import BaseRemediator
from backend.utils.logger import setup_logger

logger = setup_logger("PatchRemediator")

class PatchRemediator(BaseRemediator):
    def fix(self, target, finding_data, creds):
        """Instala atualizações de segurança em falta via PSWindowsUpdate."""
        kb_id = finding_data.get('kb_id')
        
        logger.info(f"Installing {kb_id} on  {target}")

        if not kb_id:
            return False, "KB ID not found."

        ps_state_cmd = "Get-WUList -MicrosoftUpdate -ErrorAction SilentlyContinue | Select-Object KB, Title | ConvertTo-Json"
        success_bk, _ = self.backup_mgr.save_patch_state(target, kb_id, finding_data['id'], ps_state_cmd, creds)
        
        if not success_bk:
            return False, "Failure getting the system backup."

        ps_cmd = f"""
$kbToInstall = "{kb_id}"
$taskName = "DS_Alpha_Patch_$kbToInstall"

# O teu comando original, condensado numa única string para a Tarefa Agendada
$tuoComando = "Import-Module PSWindowsUpdate -ErrorAction Stop; Write-Output 'Installing $kbToInstall...'; Install-WindowsUpdate -KBArticleID '$kbToInstall' -AcceptAll -IgnoreReboot -ErrorAction Stop; Write-Output 'INSTALL_SUCCESS'"

# 1. Definir a ação que corre o teu comando num processo PowerShell escondido
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NonInteractive -WindowStyle Hidden -Command `"$tuoComando`""

# 2. Registar a tarefa para correr com privilégios máximos (bypass ao bloqueio do WinRM)
Register-ScheduledTask -TaskName $taskName -Action $action -User "NT AUTHORITY\\SYSTEM" -RunLevel Highest -Force | Out-Null

# 3. Iniciar a instalação
Write-Output "A contornar restrição WinRM. A iniciar instalação local do $kbToInstall como SYSTEM..."
Start-ScheduledTask -TaskName $taskName

# 4. Monitorizar até terminar (Timeout de 10 minutos para não bloquear o teu Streamlit para sempre)
$timeout = 600
$sec = 0
while ((Get-ScheduledTask -TaskName $taskName).State -eq 'Running' -and $sec -lt $timeout) {{
    Start-Sleep -Seconds 10
    $sec += 10
}}

# 5. Apagar os rastos da tarefa
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false

# 6. Devolver o output esperado pelo teu controlador Python
if ($sec -ge $timeout) {{
    Write-Output "TIMEOUT_REACHED"
}} else {{
    Write-Output "INSTALL_SUCCESS"
}}
"""

        success, output = self._execute_ps_remotely(target, ps_cmd, creds)

        if success and "INSTALL_SUCCESS" in output:
            logger.info(f"Patch {kb_id} installed on  {target}. Reboot needed.")
            return True, f"{kb_id} successfully installed. To apply the patch, reboot the machine."
        
        logger.error(f"Error installing patch {kb_id} on {target}: {output}")
        return False, f"Error installing patch {kb_id} on {target}: {output}"

    def rollback(self, target, backup_file, creds):
        """Desinstala uma KB específica via WinRM usando bypass de Tarefa Agendada."""
        logger.warning(f"Rollback patch on {target} using {backup_file}")
        
        try:
            parts = backup_file.split('_')
            kb_id = next((part for part in parts if part.startswith('KB')), None)
            
            if not kb_id:
                return False, "It was not possible to identify the KB ID from the backup file name."

            # Usar a Tarefa Agendada também para a desinstalação
            ps_cmd = f"""
            $kbToUninstall = "{kb_id}"
            $taskName = "DS_Alpha_Rollback_$kbToUninstall"

            # Comando de desinstalação
            $tuoComando = "Import-Module PSWindowsUpdate -ErrorAction Stop; Uninstall-WindowsUpdate -KBArticleID '$kbToUninstall' -AcceptAll -IgnoreReboot -ErrorAction Stop; Write-Output 'UNINSTALL_SUCCESS'"

            # 1. Ação a correr como SYSTEM
            $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NonInteractive -WindowStyle Hidden -Command `"$tuoComando`""

            # 2. Registar a Tarefa
            Register-ScheduledTask -TaskName $taskName -Action $action -User "NT AUTHORITY\\SYSTEM" -RunLevel Highest -Force | Out-Null
            
            # 3. Iniciar Desinstalação
            Write-Output "A iniciar rollback local do $kbToUninstall como SYSTEM..."
            Start-ScheduledTask -TaskName $taskName
            
            # 4. Monitorizar (Timeout 10 mins)
            $timeout = 600
            $sec = 0
            while ((Get-ScheduledTask -TaskName $taskName).State -eq 'Running' -and $sec -lt $timeout) {{
                Start-Sleep -Seconds 10
                $sec += 10
            }}
            
            # 5. Limpeza de rastos
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
            
            # 6. Output de Controlo
            if ($sec -ge $timeout) {{
                Write-Output "TIMEOUT_REACHED"
            }} else {{
                Write-Output "UNINSTALL_SUCCESS"
            }}
            """

            success, output = self._execute_ps_remotely(target, ps_cmd, creds)
            
            if success and "UNINSTALL_SUCCESS" in output:
                return True, f"Rollback successfully finished. KB {kb_id} removed. Reboot the machine manually."
                
            return False, f"Error uninstalling: {output}"

        except Exception as e:
            logger.error(f"Error uninstalling: {e}")
            return False, str(e)