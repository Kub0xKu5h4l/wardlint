import time
import warnings
import requests
from urllib3.exceptions import InsecureRequestWarning
from wardlint.core.config import load_config

# grabs basic HTTP info and response metadata for the target url
def scan_info(url: str):
    cfg = load_config()
    timeout = cfg['DEFAULT_TIMEOUT']
    user_agent = cfg['USER_AGENT']

    headers = {
        'User-Agent': user_agent,
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.5'
    }

    start_time = time.time()
    try:
        # TODO: maybe add retry logic for flaky connections later
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', InsecureRequestWarning)
            response = requests.get(
                url,
                headers=headers,
                timeout=timeout,
                allow_redirects=True,
                verify=False  # ignore ssl errors for self-signed certs
            )
        elapsed_time = round(time.time() - start_time, 2)

        server_header = response.headers.get('Server', 'Not Specified / Unknown')
        content_type = response.headers.get('Content-Type', 'Unknown')
        page_size = len(response.content)
        redirect_count = len(response.history)
        final_url = response.url

        if page_size < 1024:
            size_str = f"{page_size} Bytes"
        elif page_size < 1024 * 1024:
            size_str = f"{round(page_size / 1024, 2)} KB"
        else:
            size_str = f"{round(page_size / (1024 * 1024), 2)} MB"

        return {
            'success': True,
            'target_url': url,
            'final_url': final_url,
            'status_code': response.status_code,
            'response_time': elapsed_time,
            'server_header': server_header,
            'content_type': content_type,
            'page_size_bytes': page_size,
            'page_size_str': size_str,
            'redirect_count': redirect_count,
            'response_obj': response,
            'error': None
        }
    except requests.exceptions.Timeout:
        return {
            'success': False,
            'error': f"Connection timed out after {timeout} seconds while reaching {url}."
        }
    except requests.exceptions.ConnectionError as e:
        return {
            'success': False,
            'error': f"Failed to establish connection to {url}. Website may be offline or unreachable."
        }
    except requests.exceptions.RequestException as e:
        return {
            'success': False,
            'error': f"HTTP Request error occurred: {str(e)}"
        }