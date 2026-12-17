DOMAIN = "config_files_mcp"
CONF_APP_URL = "app_url"
DEFAULT_APP_URL = "http://local-config-files-mcp:8099"
# Hostnames the local app may have, tried in order when the default doesn't answer.
CANDIDATE_APP_URLS = [
    "http://local-config-files-mcp:8099",
    "http://local_config_files_mcp:8099",
]
BASE_PATH = "/api/config_files_mcp"
