from backend.models.base_scanner import BaseScanner
from backend.models.vulnerability import ADMisconfiguration
from ldap3 import SUBTREE
from backend.utils.logger import setup_logger

logger = setup_logger("DomainPolicyScanner")

class DomainPolicyScanner(BaseScanner):
    def __init__(self, target_fqdn, connection, base_dn):
        self.target_fqdn = target_fqdn
        self.conn = connection
        self.base_dn = base_dn

    def scan(self) -> list:
        logger.info("Auditing Domain-wide security policies.")
        results = []
        try:
            self.conn.search(
                search_base=self.base_dn,
                search_filter='(objectClass=domain)',
                search_scope=SUBTREE, 
                attributes=['ms-DS-MachineAccountQuota', 'minPwdLength', 'lockoutThreshold']
            )

            if len(self.conn.entries) > 0:
                domain_entry = self.conn.entries[0]
                logger.debug(f"Extracting policy attributes from domain: {self.base_dn}")
                
                # MAQ
                maq_value = int(domain_entry['ms-DS-MachineAccountQuota'].value) if 'ms-DS-MachineAccountQuota' in domain_entry and domain_entry['ms-DS-MachineAccountQuota'].value is not None else 10
                if maq_value > 0:
                    logger.warning(f"MAQ is elevated: {maq_value}")
                    results.append(ADMisconfiguration(
                        type="Elevated MachineAccountQuota (MAQ)", 
                        severity="High",
                        description=f"Any user can add up to {maq_value} computer accounts to the domain.",
                        affected_object=self.base_dn,
                        details="Facilitates RBCD attacks."
                    ).to_dict())

                # Password Policy
                min_pwd = int(domain_entry['minPwdLength'].value) if 'minPwdLength' in domain_entry and domain_entry['minPwdLength'].value is not None else 0
                if min_pwd < 14:
                    logger.info(f"Weak minimum password length detected: {min_pwd}")
                    results.append(ADMisconfiguration(
                        type="Weak Domain Password Policy", 
                        severity="Medium",
                        description=f"Minimum password length is only {min_pwd} characters.",
                        affected_object=self.base_dn,
                        details="Vulnerable to brute-force attacks."
                    ).to_dict())

                # Lockout
                lockout = int(domain_entry['lockoutThreshold'].value) if 'lockoutThreshold' in domain_entry and domain_entry['lockoutThreshold'].value is not None else 0
                if lockout == 0:
                    logger.warning("Account lockout threshold is disabled.")
                    results.append(ADMisconfiguration(
                        type="Account Lockout Disabled", 
                        severity="High",
                        description="Domain does not lock accounts after failed login attempts.",
                        affected_object=self.base_dn,
                        details="Enables continuous Password Spraying attacks."
                    ).to_dict())

        except Exception as e: 
            logger.error(f"Error while retrieving domain policies: {e}")
            
        return results