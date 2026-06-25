import subprocess
import logging
# Import credentials from your lab configuration
from backend.config.config import NORMAL_USER, NORMAL_PASSWORD, DOMAIN_NAME

logger = logging.getLogger("Scheduler")

def agendar_scan(tipo_agendamento: str, hora_str: str) -> tuple[bool, str]:
    # Absolute project paths
    project_path = r"C:\Users\ldapuser\Documents\PTRAD0602-DS-ALPHA"
    python_exe = f"{project_path}\\envDS\\Scripts\\python.exe"
    python_script = "schedule_scan.py"
    task_name = "PTRAD0602_AD_AutoScan"

    if tipo_agendamento == "Daily":
        trigger_ps = f"-Daily -At '{hora_str}'"
    elif tipo_agendamento == "Once":
        trigger_ps = f"-Once -At '{hora_str}'"
    else:
        return False, "Invalid scheduling type. Use 'Daily' or 'Once'."

    # Format the user as DOMAIN\User (e.g., DSkillsTest\ldapuser)
    netbios_domain = DOMAIN_NAME.split('.')[0]
    win_user = f"{netbios_domain}\\{NORMAL_USER}"

    # Passing User and Password directly from the .env to the task.
    # This grants the task a full Network Token (allowing LDAP/Kerberos).
    ps_script = f"""
    $Action = New-ScheduledTaskAction -Execute '{python_exe}' -Argument '{python_script}' -WorkingDirectory '{project_path}'
    $Trigger = New-ScheduledTaskTrigger {trigger_ps}
    $Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    
    Register-ScheduledTask -TaskName '{task_name}' -Action $Action -Trigger $Trigger -Settings $Settings -User '{win_user}' -Password '{NORMAL_PASSWORD}' -Force -RunLevel Highest
    """

    try:
        result = subprocess.run(
            ["powershell.exe", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=15
        )
        
        if result.returncode == 0:
            logger.info(f"Scheduled {tipo_agendamento} set to: {hora_str}.")
            return True, "Created Scheduled scan successfully."
        else:
            logger.error(f"Error scheduling: {result.stderr}")
            return False, f"Powershell error: {result.stderr.strip()}"
            
    except Exception as e:
        logger.error(f"Subprocess error: {str(e)}")
        return False, str(e)