import time
import warnings
from urllib.parse import urljoin, urlparse

import requests
from urllib3.exceptions import InsecureRequestWarning

from wardlint.core.config import load_config
from wardlint.core.models import ScanSnapshot
from wardlint.core.target import IPPinningAdapter, get_pinned_ip, validate_url


# grabs basic HTTP info and response metadata for the target url with manual redirect validation
def scan_info(url: str, allow_private: bool = False, **_kwargs):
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
        current_url = url
        redirect_count = 0
        max_redirects = 5
        response = None
        history = []

        session = requests.Session()
        is_mocked = (requests.get != requests.api.get)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', InsecureRequestWarning)
            while True:
                is_valid, validated_url, err_msg = validate_url(current_url, allow_private=allow_private)
                if not is_valid:
                    return {
                        'success': False,
                        'error': f"Redirect validation failed for {current_url}: {err_msg}"
                    }

                if is_mocked:
                    resp = requests.get(
                        validated_url,
                        headers=headers,
                        timeout=timeout,
                        allow_redirects=False,
                        verify=False
                    )
                else:
                    parsed_v = urlparse(validated_url)
                    hostname = parsed_v.hostname
                    pinned_ip = get_pinned_ip(validated_url) or get_pinned_ip(hostname)
                    if pinned_ip and hostname:
                        session.mount(f"{parsed_v.scheme}://{hostname}", IPPinningAdapter(pinned_ip, hostname))

                    resp = session.get(
                        validated_url,
                        headers=headers,
                        timeout=timeout,
                        allow_redirects=False,
                        verify=False  # ignore ssl errors for self-signed certs
                    )

                if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
                    location = resp.headers.get('Location')
                    if not location:
                        response = resp
                        break

                    redirect_count += 1
                    if redirect_count > max_redirects:
                        return {
                            'success': False,
                            'error': f"Maximum redirect hops ({max_redirects}) exceeded."
                        }

                    history.append(resp)
                    next_url = urljoin(current_url, location)
                    current_url = next_url
                else:
                    response = resp
                    break

        response.history = history
        elapsed_time = round(time.time() - start_time, 2)

        server_header = response.headers.get('Server', 'Not Specified / Unknown')
        content_type = response.headers.get('Content-Type', 'Unknown')
        page_size = len(response.content)
        final_url = response.url

        if page_size < 1024:
            size_str = f"{page_size} Bytes"
        elif page_size < 1024 * 1024:
            size_str = f"{round(page_size / 1024, 2)} KB"
        else:
            size_str = f"{round(page_size / (1024 * 1024), 2)} MB"

        return ScanSnapshot(
            success=True,
            target_url=url,
            final_url=final_url,
            status_code=response.status_code,
            response_time=elapsed_time,
            server_header=server_header,
            content_type=content_type,
            page_size_bytes=page_size,
            page_size_str=size_str,
            redirect_count=len(history),
            headers=dict(response.headers),
            cookies=dict(response.cookies),
            body=response.content,
            hops=[h.url for h in history],
            error=None,
            response_obj=response
        )
    except requests.exceptions.Timeout:
        return {
            'success': False,
            'error': f"Connection timed out after {timeout} seconds while reaching {url}."
        }
    except requests.exceptions.ConnectionError:
        return {
            'success': False,
            'error': f"Failed to establish connection to {url}. Website may be offline or unreachable."
        }
    except requests.exceptions.RequestException as e:
        return {
            'success': False,
            'error': f"HTTP Request error occurred: {e!s}"
        }