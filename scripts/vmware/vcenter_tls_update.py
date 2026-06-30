#!/usr/bin/env python3

#
# vCenter TLS Certificate Update
#
# Updates the VMware vCenter TLS certificate using the VMware REST API.
#
# The script compares the currently installed Let's Encrypt certificate
# with the previously deployed certificate. If the certificate has changed,
# it uploads the new certificate and trusted root chain to vCenter.
#
# Configuration
# -------------
# The script expects a configuration file named 'vcenter.json'
# located in the same directory as the script.
#
# Example:
#
# {
#   "vcenter": {
#     "theServer": "vcsa.company.com",
#     "usrname": "<udersname>",
#     "usrpwd": "<password>",
#     "crtbotpath": "/etc/letsencrypt/live",
#     "certHash": "...",
#     "lastUpdate": "2026-05-26",
#     "updates": 17,
#     "logFile": "/var/log/vcenter_cert_update.log"
#   }
# }
#
# The following files are expected in the Let's Encrypt certificate
# directory for the vCenter host:
#
#   cert.pem
#   privkey.pem
#   fullchain.pem
#   chain.pem
#   X1.pem
#   R3.pem
#
# The script creates a log file defined in vcenter.json.
#
# Exit codes
# ----------
#
# 0  Success
# 1  Certificate unchanged
# 2  Configuration file not found
# 4  Api call not recognized
# >0 Error
#
# Have fun! 
# F.Jorevall 30/6-26

__version__ = "1.0.0"
__author__ = "Freddie Jorevall"

import requests
import hashlib
import sys
import datetime
import json
from pathlib import Path
from requests.packages.urllib3.exceptions import InsecureRequestWarning

""" Disable SSL warnings """
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

EXIT_SUCCESS 	  = 0
EXIT_UNCHANGED 	  = 1
EXIT_CONFIG_ERROR = 2
EXIT_API_ERROR 	  = 4

def write_log(message: str) -> None:
    with open(logFile, "a") as file:
        file.write(message)
        file.write("\n")
    return

def log_message(message: str) -> None:
    message = f"{get_now():%Y-%m-%d %H:%M:%S} - {message}"
    if debug:
        print(message)
    write_log(message)

def load_vmware_credentials(config_file: Path) -> dict:
    if config_file.is_file():
        with open(config_file, "r") as file:
            config = json.load(file)
    else:
        log_message(f"File '{config_file}' not found.")
        exit(EXIT_CONFIG_ERROR)
    return config

def rename_file(old_file: Path, new_file: Path) -> None:
    try:
        old_file.rename(new_file)
        log_message(f"Renamed '{old_file.name}' to '{new_file.name}'.")
    except FileNotFoundError:
        log_message(f"File '{old_file}' could not be renamed.")
    except PermissionError:
        log_message("Operation not permitted.")
    except OSError as error:
        log_message(f"Unknown error '{str(error)}'")
    return

def auth_vcenter() -> str:
    log_message(f"Authenticating to vCenter '{server}' as '{api_user}'")
    response = requests.post(f"{rest_url}/com/vmware/cis/session", auth=(api_user, api_pass), verify=False)
    if response.status_code != 200:
        log_message(
            f"Error! API responded with: {response.status_code}"
            )
        return
    log_message(
        f"Authentication successful (HTTP {response.status_code})."
        )
    return response.json()['value']

def logout_vcenter() -> str:
    headers = {
        "vmware-api-session-id": sid
        }   

    response = requests.delete(
        f"{rest_url}/com/vmware/cis/session",
        headers=headers,
        verify=False
        )

    if response.status_code == 200:
        log_message("vCenter API session terminated.")
    else:
        log_message(f"Failed to terminate session (HTTP {response.status_code}).")

def api_call(sid: str, request_url: str, json_data: str, call_type: str) -> int:

    headers = {
        "vmware-api-session-id": sid,
        "Content-Type": "application/json",
    }

    if call_type == "post":
        response = requests.post(request_url, verify=False, headers=headers, data=json_data)
    elif call_type == "put":
        response = requests.put(request_url, verify=False, headers=headers, data=json_data)
    else:
        log_message(f"The API call is not recognized : {call_type}")
        exit(EXIT_API_ERROR)
    log_message(f"HTTP Status: {response.status_code}")
    return response.status_code

def gen_cert(
    certificate_data: str,
    private_key: str,
    root_certificate: str,
    ) -> str:
    certificate_payload = { 
            "cert" : certificate_data,
            "key" : private_key, 
            "root_cert": root_certificate
            }
    return json.dumps(certificate_payload)

def gen_cert_chain(root_x1: str, intermediate_r3: str) -> str:
    certificate_chain = {
        "cert_chain": {
            "cert_chain": [
                intermediate_r3,
                root_x1,
                ]
            }
        }
    return json.dumps(certificate_chain)

def load_pem_file(filename: str) -> str:
    """Read and return the contents of a PEM file."""
    with open(filename, "r") as file:
        return file.read()

def write_file(filename: Path, json_data: str) -> None:
    with open(filename, "w") as file:
        file.write(json_data)
    return

def update_certificate(certificate: str) -> int:
    response = api_call(sid, f"{cert_url}/tls", certificate, "put")
    return response

def update_root_certificate(chain: str) -> int:
    response = api_call(sid, f"{cert_url}/trusted-root-chains", chain, "post")
    return response

def get_now() -> datetime.datetime:
    return datetime.datetime.now()

debug = len(sys.argv) > 1 and sys.argv[1].lower() == "debug"

wdir            = Path(__file__).resolve().parent
config_file     = wdir / "vcenter.json"
config          = load_vmware_credentials(config_file)

vcenter_config  = config["vcenter"]
server          = vcenter_config["theServer"]
api_user        = vcenter_config["usrname"]
api_pass        = vcenter_config["usrpwd"]
cert_path       = vcenter_config["crtbotpath"]
oldHash         = vcenter_config["certHash"]
lastUpdate      = vcenter_config["lastUpdate"]
updates         = vcenter_config["updates"]
logFile         = vcenter_config["logFile"]

cert_dir        = Path(cert_path) / server
base_url        = f"https://{server}"
rest_url        = f"{base_url}/rest"
api_url         = f"{base_url}/api"

cert_url        = f"{base_url}/api/vcenter/certificate-management/vcenter"

today           = datetime.datetime.now().strftime("%Y-%m-%d")

certificate_data    = load_pem_file(cert_dir / "cert.pem")
private_key         = load_pem_file(cert_dir / "privkey.pem")
root_certificate    = load_pem_file(cert_dir / "fullchain.pem")
root_x1             = load_pem_file(cert_dir / "X1.pem")
intermediate_r3     = load_pem_file(cert_dir / "R3.pem")
chain               = load_pem_file(cert_dir / "chain.pem")

certificate_bundle  = root_x1 + chain

chain_payload           = gen_cert_chain(root_x1, intermediate_r3)
certificate_payload     = gen_cert(certificate_data, private_key, certificate_bundle)
newHash                 = hashlib.md5(certificate_payload.encode())

if debug:
    log_message("Debug mode!")

if oldHash != newHash.hexdigest():
    log_message(
        f"Certificate change detected for '{server}'. Starting update."
        )
    
    sid = auth_vcenter()

    result = update_root_certificate(chain_payload)
    
    if result != 204:
        log_message(f"Update root certificate failed: {result}")
    else:
        log_message(f"Update root certificate succeeded: {result}")

    result = update_certificate(certificate_payload)

    if result == 204:
        log_message(f"Certificate for '{server}' has been updated.")
        updates += 1
        config["vcenter"]["certHash"]=newHash.hexdigest()
        config["vcenter"]["lastUpdate"]=today
        config["vcenter"]["updates"]=updates
        updated_config = json.dumps(config, indent=4)
        rename_file(config_file,f"{config_file}.{updates}")
        write_file(config_file,updated_config)

        # After the certificate is successfully pushed to the vCenter, vCenter restarts the needed services.
        # So if you want to update third party software connection, you can start it here.
        # But, I suggest you add a timer of 5 minutes before you try to run the external command from within here.
        # And of course, catch the error and depending on error, wait some time before you issue the command again.
        
        """Close the active session with vcenter"""
        logout_vcenter()

        log_message("Certificate update completed successfully.")
        exit(EXIT_SUCCESS)
    else:
        log_message("Error running the certificate update command")
        exit(result)
else:
    log_message("Certificate is not changed, no need for update")
    exit(EXIT_UNCHANGED)
