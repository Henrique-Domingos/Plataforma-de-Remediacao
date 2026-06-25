class ADConstants:
    """
    Dicionário central de identidades e privilégios do Active Directory.
    """
    # GUIDs de Extended Rights (Direitos Estendidos)
    # Referência: https://learn.microsoft.com/en-us/windows/win32/adschema/extended-rights
    DS_REPLICATION_GET_CHANGES     = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
    DS_REPLICATION_GET_CHANGES_ALL = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
    
    DCSYNC_GUIDS = [DS_REPLICATION_GET_CHANGES, DS_REPLICATION_GET_CHANGES_ALL]

    # Access Masks (Máscaras de Acesso)
    # Referência: ACCESS_MASK em Win32
    GENERIC_ALL    = 0x10000000
    WRITE_DACL     = 0x00040000
    WRITE_OWNER    = 0x00080000
    GENERIC_WRITE  = 0x40000000

    # RIDs Bem conhecidos (Well-known RIDs)
    # Usados para filtrar grupos administrativos legítimos
    SAFE_RIDS = [
        '-512', # Domain Admins
        '-516', # Domain Controllers
        '-519', # Enterprise Admins
        '-544', # Built-in Administrators
        '-9'    # Enterprise Domain Controllers
    ]