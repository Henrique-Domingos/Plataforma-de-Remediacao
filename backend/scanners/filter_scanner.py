import datetime
from backend.models.base_scanner import BaseScanner
from backend.models.vulnerability import ADMisconfiguration
from backend.utils.logger import setup_logger
from backend.utils.translate_sid import resolve_sid_to_name

logger = setup_logger("LDAPFilterScanner")

class LDAPFilterScanner(BaseScanner):
    def __init__(self, target_fqdn, connection, base_dn):
        self.target_fqdn = target_fqdn
        self.conn = connection
        self.base_dn = base_dn

    def _calculate_filetime(self, days_ago=90):
        seconds_since_1601 = (datetime.datetime.now() - datetime.timedelta(days=days_ago) - datetime.datetime(1601, 1, 1)).total_seconds()
        return int(seconds_since_1601 * 10**7)

    def scan(self):
        logger.info("Starting LDAP filter-based scan (Delegation, UAC, Roasting).")
        results = []
        filetime_threshold = self._calculate_filetime(90)

        rules = [
            {
               "type": "Kerberoasting (Service Accounts)", 
                "filter": "(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(!(sAMAccountName=krbtgt)))", 
                "severity": "High", 
                "desc": "Active user accounts with SPNs. Susceptible to offline password cracking."
            },
            {
                "type": "Unconstrained Delegation", 
                "filter": "(&(objectCategory=Computer)(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(primaryGroupID=516)))", 
                "severity": "High", 
                "desc": "Machines storing TGTs of any user in memory."
            },
            {
                "type": "Inactive Users (>90 days)",
                "filter": f"(&(objectCategory=person)(objectClass=user)(!(sAMAccountName=krbtgt))(|(userAccountControl:1.2.840.113556.1.4.803:=2)(lastLogonTimestamp<={filetime_threshold})))",
                "severity": "Low", 
                "desc": "User accounts disabled or inactive for over 90 days."
            },
            {
                "type": "AS-REP Roasting (No Pre-Auth)", 
                "filter": "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))", 
                "severity": "High", 
                "desc": "Accounts that do not require Kerberos pre-authentication."
            },
            {
                "type": "Passwords That Never Expire", 
                "filter": "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=65536))", 
                "severity": "Medium", 
                "desc": "Accounts violating password rotation policies."
            },
            {
                "type": "Password Not Required", 
                "filter": "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=32))", 
                "severity": "High", 
                "desc": "Accounts allowing authentication without a password."
            },
            {
                "type": "Reversible Encryption Enabled", 
                "filter": "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=128))", 
                "severity": "High", 
                "desc": "AD stores passwords effectively in plaintext."
            },
            {
                "type": "Only DES Encryption Permitted", 
                "filter": "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2097152))", 
                "severity": "High", 
                "desc": "Use of obsolete and vulnerable encryption algorithm."
            },
            {
                "type": "Constrained Delegation + Protocol Transition", 
                "filter": "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=16777216))", 
                "severity": "High", 
                "desc": "Allows impersonation of any domain user to specific services."
            },
            {
                "type": "Obsolete / Disabled Accounts", 
                "filter": "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2))", 
                "severity": "Low", 
                "desc": "Disabled accounts requiring review or deletion. (remediation is deletion of the account, to rollback, make sure Active Directory Recycle Bin is enabled. Enable-ADOptionalFeature -Identity 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target 'DSkillsTest.local' )"
            },
            {
                "type": "Pre-Windows 2000 Compatible Access", 
                "filter": "(memberOf=CN=Pre-Windows 2000 Compatible Access,CN=Builtin,{})".format(self.base_dn), 
                "severity": "Medium", 
                "desc": "Check if 'Everyone' allows excessive enumeration."
            },
            {
                    "type": "Privileged Account Not in Protected Users", 
                "filter": "(&(objectCategory=person)(objectClass=user)(adminCount=1)(!(memberOf=CN=Protected Users,CN=Users,{})))".format(self.base_dn), 
                "severity": "Medium", 
                "desc": "Privileged accounts not in the Protected Users group."
            },
            {
                "type": "Privileged Account Allowed for Delegation", 
                "filter": "(&(objectCategory=person)(objectClass=user)(adminCount=1)(!(userAccountControl:1.2.840.113556.1.4.803:=1048576)))", 
                "severity": "High", 
                "desc": "Privileged account missing the 'NOT_DELEGATED' flag. Credential theft via delegation is possible."
            },
            {
                "type": "Resource-Based Constrained Delegation (RBCD)", 
                "filter": "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)", 
                "severity": "Critical", 
                "desc": "Objects allowing others to act on their behalf. Very high risk of domain compromise."
            },
            {
                "type": "Constrained Delegation (Any Protocol)", 
                "filter": "(msDS-AllowedToDelegateTo=*)", 
                "severity": "High", 
                "desc": "Accounts that can impersonate users to specific services."
            },
            {
                "type": "Shadow Credentials (KeyCredentialLink)", 
                "filter": "(msDS-KeyCredentialLink=*)", 
                "severity": "Critical", 
                "desc": "Objects with populated KeyCredentialLink. High risk of account takeover via PKINIT."
            },
            {
                "type": "PrimaryGroupID Abuse (Hidden Admin)", 
                "filter": "(&(objectCategory=person)(objectClass=user)(primaryGroupID=512)(!(sAMAccountName=Administrator)))", 
                "severity": "Critical", 
                "desc": "User with Domain Admin primary group, potentially hiding privileged access."
            }
        ]

        for rule in rules:
            try:
                logger.debug(f"Executing filter for: {rule['type']}")
                self.conn.search(
                    search_base=self.base_dn,
                    search_filter=rule["filter"],
                    attributes=['sAMAccountName', 'cn', 'objectSid']
                )
                
                for entry in self.conn.entries:
                    s_account_name = str(entry.sAMAccountName.value) if 'sAMAccountName' in entry else ""
                    
                    if not s_account_name or s_account_name == "[]":
                        if 'objectSid' in entry:
                            # Passamos o valor em string para o tradutor
                            target_object = resolve_sid_to_name(self.conn, self.base_dn, str(entry.objectSid.value))
                        else:
                            target_object = str(entry.cn.value) if 'cn' in entry else "Unknown AD Object"
                    else:
                        target_object = s_account_name

                    logger.info(f"Finding: {rule['type']} detected for {target_object}")
                    
                    # Garantir que todos os campos são strings puras para o JSON
                    results.append(ADMisconfiguration(
                        type=str(rule["type"]),
                        severity=str(rule["severity"]),
                        description=str(rule["desc"]),
                        affected_object=str(target_object),
                        details="Requires validation before remediation."
                    ).to_dict())

            except Exception as e:
                logger.error(f"Filter error in rule '{rule['type']}': {e}")

        return results