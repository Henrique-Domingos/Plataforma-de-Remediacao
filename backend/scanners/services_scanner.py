from backend.models.base_scanner import BaseScanner
from backend.models.vulnerability import ADMisconfiguration
from ldap3 import SUBTREE, BASE
from backend.utils.logger import setup_logger

logger = setup_logger("AdvancedInfraScanner")

class AdvancedInfraScanner(BaseScanner):
    def __init__(self, target_fqdn, connection, base_dn):
        self.target_fqdn = target_fqdn
        self.conn = connection
        self.base_dn = base_dn

    def scan(self) -> list:
        logger.info("Scanning for advanced infrastructure misconfigurations (AD CS, LAPS).")
        results = []
        
        # 1. AD CS (CERTIFICATE SERVICES) ON DC
        try:
            logger.debug("Checking for AD Certificate Services hosted on DC.")
            if self.conn.server.info and 'configurationNamingContext' in self.conn.server.info.other:
                config_nc = self.conn.server.info.other['configurationNamingContext'][0]
            else:
                self.conn.search('', '(objectClass=*)', search_scope=BASE, attributes=['*'])
                config_nc = str(self.conn.entries[0].configurationNamingContext.value)

            self.conn.search(
                search_base=config_nc, 
                search_filter='(objectClass=pKIEnrollmentService)', 
                search_scope=SUBTREE, 
                attributes=['dNSHostName', 'cn']
            )
            
            for entry in self.conn.entries:
                ca_host = str(entry.dNSHostName).lower()
                
                if self.target_fqdn.lower() in ca_host or ca_host in self.target_fqdn.lower():
                    logger.info(f"VULN: AD CS hosted on DC {self.target_fqdn}")
                    results.append(ADMisconfiguration(
                        type="AD CS Hosted on DC", severity="Critical",
                        description="Active Directory Certificate Services hosted on the DC itself.",
                        affected_object=self.target_fqdn,
                        details=f"CA Name: {entry.cn} | Risk of NTLM Relay (ESC8)."
                    ).to_dict())
        except Exception as e:
            logger.error(f"Error checking AD CS: {e}")

        # 2. LAPS PASSWORDS EXPOSED
        try:
            logger.debug("Checking for exposed LAPS passwords.")
            self.conn.search(search_base=self.base_dn, search_filter='(&(objectCategory=computer)(ms-Mcs-AdmPwd=*))', search_scope=SUBTREE, attributes=['sAMAccountName'])
            for entry in self.conn.entries:
                logger.info(f"LAPS password exposed for machine {entry.sAMAccountName}")
                results.append(ADMisconfiguration(
                    type="LAPS Password Exposed", 
                    severity="Critical",
                    description="Common user can read the Local Administrator password.",
                    affected_object=str(entry.sAMAccountName),
                    details="Allows immediate Lateral Movement."
                ).to_dict())
        except Exception as e: 
            logger.error(f"Error checking LAPS: {e}")

        return results