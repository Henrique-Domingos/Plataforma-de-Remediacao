from impacket.smbconnection import SMBConnection
from backend.models.base_scanner import BaseScanner
from backend.models.vulnerability import ADMisconfiguration
from backend.utils.logger import setup_logger

logger = setup_logger("SMBSigningScanner")

class SMBSigningScanner(BaseScanner):
    def __init__(self, target_fqdn, base_dn):
        self.target_fqdn = target_fqdn
        self.base_dn = base_dn

    def scan(self) -> list:
        logger.info(f"Checking SMB Signing status on: {self.target_fqdn}")
        results = []
        try:
            logger.debug(f"Attempting anonymous SMB connection to {self.target_fqdn}")
            smb_conn = SMBConnection(self.target_fqdn, self.target_fqdn)
            smb_conn.login('', '') 
            
            if not smb_conn.isSigningRequired():
                logger.warning(f"SMB Signing NOT required on {self.target_fqdn}")
                results.append(ADMisconfiguration(
                    type="SMB Signing Not Required",
                    severity="High",
                    description="The DC does not require SMB signing.",
                    affected_object=self.target_fqdn,
                    details="Network is vulnerable to NTLM Relay attacks."
                ).to_dict())
            else:
                logger.info(f"SMB Signing is required on {self.target_fqdn}. Safe.")
            
            smb_conn.logoff()
        except Exception as e: 
            logger.error(f"SMB Signing scan failed on {self.target_fqdn}: {e}")
            
        return results