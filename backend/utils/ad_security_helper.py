import uuid
import binascii
from backend.utils.ad_constants import ADConstants

class ADSecurityHelper:
    # Static mapping for Well-Known SIDs that aren't in the LDAP directory
    WELL_KNOWN_SIDS = {
        "S-1-5-18": "LocalSystem",
        "S-1-5-19": "LocalService",
        "S-1-5-20": "NetworkService",
        "S-1-1-0": "Everyone",
        "S-1-5-32-544": "Builtin\\Administrators",
        "S-1-5-32-545": "Builtin\\Users",
        "S-1-5-32-554": "Builtin\\Pre-Windows 2000 Compatible Access",
        "S-1-5-11": "Authenticated Users"
    }

    @staticmethod
    def is_privileged_sid(sid: str) -> bool:
        return any(sid.endswith(rid) for rid in ADConstants.SAFE_RIDS)

    @staticmethod
    def get_ace_guid(ace) -> str:
        try:
            raw_guid = ace['Ace']['ObjectType']
            if len(raw_guid) == 16:
                return str(uuid.UUID(bytes_le=raw_guid)).lower()
        except (ValueError, KeyError, TypeError):
            pass
        return ""

    @staticmethod
    def has_critical_control_mask(mask_int: int) -> bool:
        critical_bits = (ADConstants.GENERIC_ALL | ADConstants.WRITE_DACL | ADConstants.WRITE_OWNER)
        return (mask_int & critical_bits) != 0

    @classmethod
    def resolve_sid_to_name(cls, connection, sid_str, base_dn):
        """
        Resolves a SID to a friendly name using Well-Known mapping or binary LDAP search.
        """
        # 1. Check Well-Known SIDs first
        if sid_str in cls.WELL_KNOWN_SIDS:
            return f"{cls.WELL_KNOWN_SIDS[sid_str]} (Well-Known)"

        # 2. Domain Object Resolution (Binary Search)
        try:
            
            # If the SID is from another partition or a deleted object, it might still return null.
            search_filter = f"(objectSid={sid_str})"
            
            connection.search(
                search_base=base_dn,
                search_filter=search_filter,
                attributes=['sAMAccountName', 'objectClass', 'displayName']
            )

            if connection.entries:
                entry = connection.entries[0]
                # Fallback to displayName if sAMAccountName is missing (unlikely for users/groups)
                name = entry.sAMAccountName.value if 'sAMAccountName' in entry else entry.displayName.value
                return f"{name}"
            
            # 3. Last resort: Check if it's a Deleted Object (requires special LDAP controls)
            # For now, we return the SID if resolution fails
            logger_msg = f"SID {sid_str} could not be resolved in the current base."
            return f"Unresolved: {sid_str}"

        except Exception as e:
            return f"Error resolving SID: {sid_str}"