import sys
import os

root_path = os.path.abspath(os.path.dirname(__file__))
if root_path not in sys.path:
    sys.path.append(root_path)

os.chdir(root_path)

from backend.utils.logger import setup_logger
from backend.controllers.scan_controller import ScanController

logger = setup_logger("AutoScan")

if __name__ == "__main__":
    logger.info("Initiating scheduled scan...")
    try:
        app = ScanController()
        app.run_full_scan()
        logger.info("Scheduled scan completed successfully.")
    except Exception as e:
        logger.critical(f"Scheduled scan failed due to: {str(e)}", exc_info=True)