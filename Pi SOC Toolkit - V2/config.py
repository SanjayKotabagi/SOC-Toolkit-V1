import os
from dotenv import load_dotenv

# Load .env file if present
load_dotenv()

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "c0e98bb5e478ab006c5fdd2f2885716ba42a7bc702c562d3e52045d366555f8b")
URLSCAN_API_KEY = os.getenv("URLSCAN_API_KEY", "0198d9f9-ce0b-72f7-848e-4b210c41d872")
ABUSEIPDB_KEY = os.environ.get("ABUSEIPDB_KEY", "")    # AbuseIPDB key (optional)
IPGEO_API = os.environ.get("IPGEO_API", "")         

# Some tuning values
URLSCAN_POLL_MAX_TRIES = 8
URLSCAN_POLL_INTERVAL_SECONDS = 4
