import os
from backend.models.base_remediator import BaseRemediator
from backend.utils.logger import setup_logger

logger = setup_logger("ACLRemediator")

class ACLRemediator(BaseRemediator):
    def fix(self, target, finding_data, creds):
        finding_id = finding_data.get('id')
        vuln_type = finding_data.get('type')
        account_name = finding_data.get('affected_object')
        
        clean_name = account_name.split(" (")[0] if " (" in account_name else account_name
         
        logger.info(f"Remediating {vuln_type}: {clean_name} on DC {target}")

        self.backup_mgr.backup_winrm_config(target, "DomainRoot_ACL", finding_id, creds)
        do_it = "$true"
        dont_do_it = "$false"
        do_dcsync = do_it if vuln_type == "DCSync Rights Detected" else dont_do_it
        do_spn = do_it if vuln_type == "Kerberoasting Potential (SPN Write)" else dont_do_it
        do_critical = do_it if vuln_type == "Domain Root Control (Critical)" else dont_do_it

        ps_cmd = r"""
        Import-Module ActiveDirectory
        $dn = (Get-ADDomain).DistinguishedName
        $account = "{0}"
        
        $authDCSync = {1}
        $authSPN = {2}
        $authCritical = {3}
        
        $adObj = Get-ADObject -Filter "sAMAccountName -eq '$account' -or sAMAccountName -eq '$account$'"
        if (-not $adObj) {{ Write-Output "ERROR: '$account' not found."; exit 1 }}
        $targetSid = $adObj.ObjectSID

        $dcsyncGuids = @(
            "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", 
            "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", 
            "89e95b76-444d-4c62-991a-0facbeda640c"
        )
        $spnWriteGuid = "28630e85-ad31-11d1-883b-00c04fb9603f"
        $criticalRights = @("GenericAll", "WriteDacl", "WriteOwner")

        $acl = Get-Acl "AD:\$dn"
        $newAcl = New-Object System.DirectoryServices.ActiveDirectorySecurity
        $removed = 0

        foreach ($rule in $acl.Access) {{
            $isTarget = ($rule.SecurityIdentifier -eq $targetSid)
            $ruleGuid = $rule.ObjectType.ToString()
            $matchDCSync = ($authDCSync -and $ruleGuid -in $dcsyncGuids)
            $matchSPN = ($authSPN -and $rule.ActiveDirectoryRights.ToString() -match "WriteProperty" -and $ruleGuid -eq $spnWriteGuid)
            $matchWrite = $false
            if ($authCritical) {{
                $matchWrite = ($rule.ActiveDirectoryRights.ToString() -split "," | Where-Object {{ $_.trim() -in $criticalRights }}) -ne $null
            }}
            if ($isTarget -and ($matchDCSync -or $matchWrite -or $matchSPN)) {{
                $removed++
                continue 
            }}
            $newAcl.AddAccessRule($rule)
        }}

        if ($removed -gt 0) {{
            Set-Acl "AD:\$dn" -AclObject $newAcl
            Write-Output "Success: Removed permissions successfully."
        }} else {{
            Write-Output "WARNING: No permissions found for user $account."
        }}
        """.format(clean_name, do_dcsync, do_spn, do_critical)

        success, output = self._execute_ps_remotely(target, ps_cmd, creds)
        return success, output

    def rollback(self, target, backup_file, creds):
        """
        Restaura a ACL original do domínio a partir da string SDDL.
        """
        logger.info(f"Initiating rollback on {target} using {backup_file}")
        
        path = os.path.join(self.backup_mgr.backup_root, backup_file)
        
        try:
            if not os.path.exists(path):
                return False, f"Backup file not found on: {path}"
            
            with open(path, 'r', encoding='utf-8') as f:
                sddl_content = f.read().strip()

            if not sddl_content.startswith("O:"):
                return False, "Backup file does not contain valid SDDL."

            ps_cmd = r"""
            Import-Module ActiveDirectory
            $dn = (Get-ADDomain).DistinguishedName
            $sddl = '{0}'
            
            $acl = Get-Acl "AD:\$dn"
            try {{
                $acl.SetSecurityDescriptorSddlForm($sddl)
                Set-Acl "AD:\$dn" -AclObject $acl
                Write-Output "Success: Domain ACL successfully restored."
            }} catch {{
                Write-Error "Error aplying SDDL: $($_.Exception.Message)"
                exit 1
            }}
            """.format(sddl_content)

            success, output = self._execute_ps_remotely(target, ps_cmd, creds)
            return (True, output) if success else (False, f"WinRM error: {output}")

        except Exception as e:
            logger.error(f"Rollback error: {str(e)}")
            return False, str(e)