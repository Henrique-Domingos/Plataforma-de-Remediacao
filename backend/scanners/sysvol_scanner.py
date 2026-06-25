import io
import re
import xml.etree.ElementTree as ET
from impacket.smbconnection import SMBConnection
from backend.models.base_scanner import BaseScanner
from backend.models.vulnerability import ADMisconfiguration
from backend.config.config import DOMAIN_NAME, NORMAL_USER, NORMAL_PASSWORD
from backend.utils.logger import setup_logger

logger = setup_logger("SysvolScanner")

class SysvolScanner(BaseScanner):
    def __init__(self, target_fqdn, base_dn):
        super().__init__()
        self.target_fqdn = target_fqdn
        self.base_dn = base_dn
        self.domain = DOMAIN_NAME
        self.username = NORMAL_USER
        self.password = NORMAL_PASSWORD
        self.gpp_xml_files = ['groups.xml', 'services.xml', 'printers.xml', 'drives.xml', 'datasources.xml', 'tasks.xml']
        self.script_extensions = ('.ps1', '.bat', '.vbs', '.txt', '.inf', '.xml')
        self.secret_regex = re.compile(r'(?i)(pass|pwd|secret|auth|key|token|creds).*[=:]\s*(["\']?)([^"\']{4,})\2')

    def scan(self) -> list:
        logger.info(f"Starting SYSVOL audit on target: {self.target_fqdn}")
        results = []
        try:
            logger.debug("Connecting to SMB share for SYSVOL analysis.")
            smb_conn = SMBConnection(self.target_fqdn, self.target_fqdn)
            smb_conn.login(self.username, self.password, self.domain)
            
            found_files = self._recursive_find_files(smb_conn, 'SYSVOL', '*')
            logger.info(f"Located {len(found_files)} files in SYSVOL for analysis.")
            
            for file_path in found_files:
                file_lower = file_path.lower()
                content = self._read_file_content(smb_conn, 'SYSVOL', file_path)
                if not content: continue

                if any(target in file_lower for target in self.gpp_xml_files):
                    logger.debug(f"Parsing GPP XML file: {file_path}")
                    creds = self._parse_gpp_xml(content)
                    for cred in creds:
                        logger.info(f"VULN: cPassword found in {file_path}")
                        results.append(ADMisconfiguration(
                            type="GPP Password Exposed",
                            severity="Critical",
                            description="Encrypted credentials found in SYSVOL. Possible to decrypt with known AES key.",
                            affected_object=file_path,
                            details=f"User: {cred['user']} | Password: {cred['pass']}"
                        ).to_dict())

                elif file_lower.endswith(self.script_extensions):
                    secrets = self.secret_regex.findall(content)
                    if secrets:
                        found_values = [s[2].strip() for s in secrets if len(s[2].strip()) > 3]
                        if found_values:
                            logger.info(f"VULN: Plaintext secrets found in script {file_path}")
                            results.append(ADMisconfiguration(
                                type="Hardcoded Secrets in Script",
                                severity="High",
                                description="Potential plaintext secrets found in script files.",
                                affected_object=file_path,
                                details=f"Detected: {', '.join(found_values[:3])}..." 
                            ).to_dict())

            smb_conn.logoff()
        except Exception as e: 
            logger.error(f"SYSVOL scan aborted due to error: {e}")

        logger.info(f"SYSVOL scan finished. Found {len(results)} vulnerabilities.")
        return results

    def _recursive_find_files(self, smb_conn, share_name, path):
        files = []
        try:
            for f in smb_conn.listPath(share_name, path):
                name = f.get_longname()
                if name in ['.', '..']: continue
                new_path = path.replace('*', '') + name
                if f.is_directory():
                    files.extend(self._recursive_find_files(smb_conn, share_name, new_path + '\\*'))
                else:
                    files.append(new_path)
        except Exception: pass
        return files

    def _read_file_content(self, smb_conn, share_name, file_path):
        try:
            file_data = io.BytesIO()
            smb_conn.getFile(share_name, file_path, file_data.write)
            return file_data.getvalue().decode('utf-8', errors='ignore')
        except Exception: return None

    def _parse_gpp_xml(self, xml_content):
        found_creds = []
        try:
            root = ET.fromstring(xml_content)
            for node in root.iter():
                if 'cPassword' in node.attrib:
                    user = node.attrib.get('userName', node.attrib.get('name', 'Unknown'))
                    encrypted_pass = node.attrib['cPassword']
                    found_creds.append({'user': user, 'pass': encrypted_pass})
        except Exception: pass
        return found_creds