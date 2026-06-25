import hashlib
from impacket.ldap.ldaptypes import SR_SECURITY_DESCRIPTOR
from ldap3 import SUBTREE  # Novo import obrigatório
from backend.models.base_scanner import BaseScanner
from backend.models.vulnerability import ADMisconfiguration
from backend.utils.ad_constants import ADConstants
from backend.utils.ad_security_helper import ADSecurityHelper
from backend.utils.logger import setup_logger

logger = setup_logger("ACLScanner")

class ACLScanner(BaseScanner):
    def __init__(self, target_fqdn, connection, base_dn):
        """
        Scanner de ACL Profundo (Deep Scan).
        Inspeciona a Raiz do Domínio e todas as Organizational Units (OUs).
        """
        self.target_fqdn = target_fqdn
        self.conn = connection
        self.base_dn = base_dn
        # LDAP Control para extrair apenas a DACL
        self.controls = [('1.2.840.113556.1.4.801', True, b'\x30\x03\x02\x01\x04')]
        
        self.SPN_WRITE_GUID = "28630e85-ad31-11d1-883b-00c04fb9603f"
        self.ADS_RIGHT_DS_WRITE_PROP = 0x20

    def scan(self) -> list:
        logger.info(f"Starting ACL scan on {self.base_dn} and all sub-OUs...")
        findings_map = {} 
        
        # Agora recebemos uma lista de tuplos: [(distinguishedName, sd_raw), ...]
        target_objects = self._get_security_descriptors()
        
        if not target_objects:
            logger.warning("Error getting Security Descriptors or no targets found.")
            return []

        logger.info(f"Analyzing ACLs for {len(target_objects)} directory objects...")

        # Iterar sobre o Domínio e todas as OUs encontradas
        for obj_dn, sd_raw in target_objects:
            sd = SR_SECURITY_DESCRIPTOR()
            sd.fromString(sd_raw)
            
            if not sd['Dacl'] or not sd['Dacl']['Data']:
                continue

            ace_list = sd['Dacl']['Data']

            for ace in ace_list:
                trustee_sid = ace['Ace']['Sid'].formatCanonical()
                
                # 1. Ignorar Grupos Privilegiados legítimos
                if ADSecurityHelper.is_privileged_sid(trustee_sid):
                    continue

                ace_type = ace['TypeName']
                mask = int(ace['Ace']['Mask']['Mask'])
                ace_guid = ADSecurityHelper.get_ace_guid(ace) if "OBJECT_ACE" in ace_type else None
                
                vulnerabilities = []

                # A. Deteção de DCSync
                if ace_guid in ADConstants.DCSYNC_GUIDS:
                    vulnerabilities.append({
                        "type": "DCSync Rights Detected",
                        "severity": "Critical",
                        "desc": "Explicit Active Directory replication rights (DCSync).",
                        "details": f"DS-Replication-Get-Changes extended right detected via GUID: {ace_guid}"
                    })

                # B. Deteção de Kerberoasting
                if ace_guid == self.SPN_WRITE_GUID and (mask & self.ADS_RIGHT_DS_WRITE_PROP):
                    vulnerabilities.append({
                        "type": "Potential Kerberoasting exploration (SPN Write)",
                        "severity": "High",
                        "desc": "Write privileges over the servicePrincipalName (SPN) attribute.",
                        "details": "Allows arbitrary SPN injection, exposing the account to offline Kerberoasting attacks."
                    })

                # C. Deteção de Controlo Crítico (Dinâmico: Raiz vs OU)
                if ADSecurityHelper.has_critical_control_mask(mask):
                    is_domain_root = (obj_dn.lower() == self.base_dn.lower())
                    vulnerabilities.append({
                        "type": "Domain Root Control (Critical)" if is_domain_root else "OU Control (High Risk)",
                        "severity": "Critical" if is_domain_root else "High",
                        "desc": f"Critical control rights (GenericAll, WriteDacl, or WriteOwner) over '{obj_dn}'.",
                        "details": f"Dangerous access mask identified: {hex(mask)}"
                    })

                if vulnerabilities:
                    resolved_name = ADSecurityHelper.resolve_sid_to_name(self.conn, trustee_sid, self.base_dn)
                    
                    for v in vulnerabilities:
                        finding = ADMisconfiguration(
                            type=v["type"],
                            severity=v["severity"],
                            description=f"'{resolved_name}' has {v['desc']}",
                            affected_object=resolved_name,
                            # Guardamos o DN do objeto afetado nos detalhes para o Remediador saber onde atuar
                            details=f"{v['details']} | SID: {trustee_sid} | Target_DN: {obj_dn}"
                        )
                        
                        # Chave Única atualizada para incluir o DN do objeto.
                        # Um utilizador pode ter controlo abusivo sobre a OU1 e a OU2 simultaneamente.
                        unique_key = f"{trustee_sid}_{v['type']}_{obj_dn}"
                        findings_map[unique_key] = finding.to_dict()

        results = list(findings_map.values())
        logger.info(f"Deep ACL scanner finished. Found {len(results)} misconfigurations.")
        return results

    def _get_security_descriptors(self):
        """Procura o atributo binário nTSecurityDescriptor na Raiz do Domínio e em TODAS as OUs."""
        targets = []
        try:
            self.conn.search(
                search_base=self.base_dn,
                # O filtro mágico que expande a visão do scanner
                search_filter='(|(objectClass=domain)(objectClass=organizationalUnit))',
                search_scope=SUBTREE,
                attributes=['distinguishedName', 'nTSecurityDescriptor'],
                controls=self.controls
            )
            
            for entry in self.conn.entries:
                if 'nTSecurityDescriptor' in entry and entry.nTSecurityDescriptor.raw_values:
                    dn = str(entry.distinguishedName.value)
                    sd_raw = entry.nTSecurityDescriptor.raw_values[0]
                    targets.append((dn, sd_raw))
                    
            return targets
        except Exception as e:
            logger.error(f"Failure in deep ACL search: {e}")
            return []