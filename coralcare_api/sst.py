"""Sea Surface Temperature lookup (FR5).

Primary source: NOAA Coral Reef Watch daily 5 km SST (CoralTemp, dataset NOAA_DHW)
served through NOAA CoastWatch ERDDAP. If that fails (e.g. the point is on land or the
service is down) the Open-Meteo Marine API is used as a fallback. When both fail the
function returns None and the observation is saved without SST (UC2 alternative flow 5a).
"""
import math
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout

import requests

NOAA_URL = ("https://coastwatch.pfeg.noaa.gov/erddap/griddap/NOAA_DHW.json"
            "?CRW_SST%5B(last)%5D%5B({lat})%5D%5B({lon})%5D")
OPEN_METEO_URL = ("https://marine-api.open-meteo.com/v1/marine"
                  "?latitude={lat}&longitude={lon}&current=sea_surface_temperature")
TIMEOUT = 5


def _noaa(lat, lon):
    r = requests.get(NOAA_URL.format(lat=round(lat, 3), lon=round(lon, 3)), timeout=TIMEOUT)
    r.raise_for_status()
    table = r.json()["table"]
    col = table["columnNames"].index("CRW_SST")
    value = table["rows"][0][col]
    return None if value is None or (isinstance(value, float) and math.isnan(value)) else float(value)


def _open_meteo(lat, lon):
    r = requests.get(OPEN_METEO_URL.format(lat=lat, lon=lon), timeout=TIMEOUT)
    r.raise_for_status()
    value = r.json().get("current", {}).get("sea_surface_temperature")
    return None if value is None else float(value)


_POOL = ThreadPoolExecutor(max_workers=4)
_NOAA_DOWN_UNTIL = 0.0          # skip NOAA for a while after it fails (circuit breaker)
NOAA_RETRY_AFTER = 15 * 60      # seconds


def _safe(fn, lat, lon):
    try:
        return fn(lat, lon)
    except Exception:
        return None


def get_sst(lat, lon):
    """Return (sst_celsius or None, source name or None).

    NOAA Coral Reef Watch and Open-Meteo are queried in parallel. NOAA is preferred, but
    the user never waits more than about one second for it once Open-Meteo has answered.
    If NOAA fails or is too slow, it is skipped for 15 minutes so later requests stay fast.
    """
    global _NOAA_DOWN_UNTIL
    if lat is None or lon is None:
        return None, None
    use_noaa = time.time() >= _NOAA_DOWN_UNTIL
    noaa = _POOL.submit(_safe, _noaa, lat, lon) if use_noaa else None
    meteo = _POOL.submit(_safe, _open_meteo, lat, lon)
    try:
        meteo_value = meteo.result(timeout=TIMEOUT)
    except FuturesTimeout:
        meteo_value = None
    if noaa is not None:
        try:
            noaa_value = noaa.result(timeout=1.0 if meteo_value is not None else TIMEOUT)
        except FuturesTimeout:
            noaa_value = None
        if noaa_value is not None:
            return round(noaa_value, 2), "NOAA Coral Reef Watch"
        _NOAA_DOWN_UNTIL = time.time() + NOAA_RETRY_AFTER   # failed or too slow
    if meteo_value is not None:
        return round(meteo_value, 2), "Open-Meteo Marine"
    return None, None
