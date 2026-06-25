from backend.models.base_scanner import BaseScanner
from backend.models.vulnerability import ADMisconfiguration
from backend.utils.logger import setup_logger

logger = setup_logger("DescriptionScanner")

class DescriptionScanner(BaseScanner):
    def __init__(self, target_fqdn, connection, base_dn):
        self.target_fqdn = target_fqdn
        self.conn = connection
        self.base_dn = base_dn
        self.shady_words = ["password", "senha", "pass", "123", "secret", "admin", "temp", "temporary","default","confidential", "creadencials"]

    def scan(self):
        logger.info("Starting sensitive information mining in object descriptions.")
        findings = []
        ldap_filter = "(&(objectCategory=person)(objectClass=user)(description=*))"
        
        try:
            logger.debug(f"Running LDAP search for descriptions in: {self.base_dn}")
            self.conn.search(
                search_base=self.base_dn, 
                search_filter=ldap_filter, 
                attributes=['sAMAccountName', 'description']
            )
            
            logger.debug(f"Retrieved {len(self.conn.entries)} entries with descriptions.")
            
            for entry in self.conn.entries:
                desc = str(entry.description).lower()
                user = str(entry.sAMAccountName)
                matched = [w for w in self.shady_words if w in desc]
                
                if matched:
                    logger.info(f"Found sensitive keyword match for user {user}: {matched}")
                    findings.append(ADMisconfiguration(
                        type="Sensitive Info in Description", 
                        severity="Medium",
                        description="Potential password or sensitive data found in the description attribute.",
                        affected_object=user,
                        details=f"Matched keywords: {matched} | Content: {entry.description}"
                    ).to_dict())
        except Exception as e:
            logger.error(f"Failed to scan descriptions: {e}")
            
        logger.info(f"Description mining completed. Found {len(findings)} potential leaks.")
        return findings
    
    
    