from backend.utils.logger import setup_logger
logger = setup_logger("TranslateSID")

def resolve_sid_to_name(connection, base_dn, sid: str) -> str:
    if not connection or not sid or sid == "[]":
        return "Unknown Object"

    
    if not sid.startswith("S-1-"):
        return sid

    search_filter = f"(objectSid={sid})"
    try:
        connection.search(
            search_base=base_dn,
            search_filter=search_filter,
            attributes=['sAMAccountName', 'cn', 'displayName']
        )
        
        if connection.entries:
            entry = connection.entries[0]
            return (getattr(entry, 'sAMAccountName', None) or 
                    getattr(entry, 'cn', None) or 
                    getattr(entry, 'displayName', None) or 
                    sid)
            
    except Exception as e:
        logger.error(f"Failed to translate SID {sid}: {e}")
    
    return sid