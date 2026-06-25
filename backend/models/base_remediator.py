import subprocess
from abc import ABC, abstractmethod
from backend.utils.logger import setup_logger

class BaseRemediator(ABC):
    def __init__(self, backup_manager):
        self.backup_mgr = backup_manager
        self.logger = setup_logger(self.__class__.__name__)

    @abstractmethod
    def fix(self, target, finding_data, creds):
        pass

    @abstractmethod
    def rollback(self, target, backup_file, creds):
        pass

    def _execute_ps_remotely(self, target, command, creds):
        """
        Motor de execução WinRM Centralizado.
        DRY: Alterações aqui refletem-se em todos os remediadores.
        """
        user, pwd, domain = creds.get('user'), creds.get('pwd'), creds.get('domain')
        
        # CORREÇÃO: Forçar UPN para evitar que o WinRM assuma contas locais no DC
        upn = f"{user}@{domain}" if "@" not in user else user
        
        # Script centralizado para gerar o objeto de credencial e executar
        ps_wrapper = f"""
        $p = ConvertTo-SecureString "{pwd}" -AsPlainText -Force
        $c = New-Object System.Management.Automation.PSCredential("{upn}", $p)
        Invoke-Command -ComputerName "{target}" -Credential $c -ScriptBlock {{ {command} }}
        """
        
        try:
            res = subprocess.run(
                ["powershell", "-Command", ps_wrapper], 
                capture_output=True, 
                text=True, 
                timeout=60
            )
            
            if res.returncode == 0:
                return True, res.stdout.strip()
            else:
                error_msg = res.stderr.strip() or res.stdout.strip()
                self.logger.error(f"WinRM error on {target}: {error_msg}")
                return False, error_msg
                
        except subprocess.TimeoutExpired:
            return False, f"Timeout: Server {target} did not responde."
        except Exception as e:
            return False, f"Critical error: {str(e)}"