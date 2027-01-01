# File: rsasa_connector.py
#
# Copyright (c) 2017-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.
#
#
# Phantom imports
import calendar
import hashlib
import json
import re
import time
from datetime import datetime, timedelta
from urllib.parse import quote, urlsplit

import phantom.app as phantom
import requests
from bs4 import BeautifulSoup

import parse_incidents as pi

# THIS Connector imports
import rsasa_consts as consts


class RetVal(tuple):
    def __new__(cls, status, data):
        return tuple.__new__(RetVal, (status, data))


class RSASAConnector(phantom.BaseConnector):
    ACTION_ID_TEST_ASSET_CONNECTIVITY = "test_connectivity"
    ACTION_ID_RESTART_SERVICE = "restart_service"
    ACTION_ID_LIST_INCIDENTS = "list_incidents"
    ACTION_ID_LIST_DEVICES = "list_devices"
    ACTION_ID_LIST_ALERTS = "list_alerts"
    ACTION_ID_LIST_EVENTS = "list_events"
    ACTION_ID_ON_POLL = "on_poll"

    def __init__(self):
        # Call the BaseConnectors init first
        super().__init__()

        self._state = {}
        self._csrf = None
        self._session = None
        self._cookies = None
        self._base_url = None
        self._inc_mgnt_id = None

    def initialize(self):
        """
        Initializes the authentication tuple that the REST call needs

        :return:
        """
        config = self.get_config()

        self._base_url = config[consts.RSASA_JSON_URL].strip("/")

        self._session = requests.Session()

        self._state = self.load_state()

        if not self._state:
            return phantom.APP_ERROR

        ret_val = self._login()

        return ret_val

    def _login(self):
        config = self.get_config()

        current_origin = self._get_url_origin(config[consts.RSASA_JSON_URL])
        if current_origin is None:
            return self.set_status(
                phantom.APP_ERROR, "Asset URL must use HTTP or HTTPS and include a valid host."
            )

        credential_origin = self._state.get(consts.RSASA_JSON_CREDENTIAL_ORIGIN)
        if credential_origin and credential_origin != current_origin:
            return self.set_status(
                phantom.APP_ERROR,
                "The asset URL origin has changed since these credentials were first used. "
                "Restore the original URL or create a new asset for the new server.",
            )

        url = f"{config[consts.RSASA_JSON_URL]}/j_spring_security_check"

        data = {
            "j_username": config[consts.RSASA_JSON_USERNAME],
            "j_password": config[consts.RSASA_JSON_PASSWORD],
        }

        try:
            r = self._session.post(
                url,
                data=data,
                verify=config.get(consts.RSASA_JSON_VERIFY_SERVER_CERT, True),
                timeout=consts.RSASA_DEFAULT_REQUEST_TIMEOUT,
            )
        except requests.exceptions.Timeout:
            if self.get_action_identifier() == self.ACTION_ID_TEST_ASSET_CONNECTIVITY:
                self.save_progress(consts.RSASA_ERR_TEST_CONNECTIVITY)
            return self.set_status(phantom.APP_ERROR, consts.RSASA_ERR_SERVER_TIMEOUT)
        except Exception as e:
            if self.get_action_identifier() == self.ACTION_ID_TEST_ASSET_CONNECTIVITY:
                self.save_progress(consts.RSASA_ERR_TEST_CONNECTIVITY)
            return self.set_status(phantom.APP_ERROR, f"Unable to connect to server. Error: {e!s}")

        search_token = '"csrf-token" content="'

        if search_token not in r.text:
            if self.get_action_identifier() == self.ACTION_ID_TEST_ASSET_CONNECTIVITY:
                self.save_progress(consts.RSASA_ERR_TEST_CONNECTIVITY)
            return self.set_status(phantom.APP_ERROR, "Could not find csrf token in response text.")

        csrf_index = re.search(search_token, r.text).end()

        self._csrf = r.text[csrf_index : csrf_index + 36]

        session_id = self._session.cookies.get("JSESSIONID")

        if session_id is None:
            if self.get_action_identifier() == self.ACTION_ID_TEST_ASSET_CONNECTIVITY:
                self.save_progress(consts.RSASA_ERR_TEST_CONNECTIVITY)
            return self.set_status(phantom.APP_ERROR, "Required Cookie value missing in response")

        self._cookies = self._session.cookies

        inc_man_name = config.get(consts.RSASA_JSON_INCIDENT_MANAGER)

        # make the call to get the device manager, to verify the cookie
        query_params = {
            "page": 1,
            "start": 0,
            "limit": 100,
            "sort": [{"property": "displayType", "direction": "ASC"}],
        }

        endpoint = "/common/devices/types/INCIDENT_MANAGEMENT"

        ret_val, data = self._make_rest_call(endpoint, self, params=query_params)

        if phantom.is_fail(ret_val):
            if self.get_action_identifier() == self.ACTION_ID_TEST_ASSET_CONNECTIVITY:
                self.save_progress(consts.RSASA_ERR_TEST_CONNECTIVITY)
            return self.get_status()

        data = data.get("data")

        if not data:
            if self.get_action_identifier() == self.ACTION_ID_TEST_ASSET_CONNECTIVITY:
                self.save_progress(consts.RSASA_ERR_TEST_CONNECTIVITY)
            return self.set_status(
                phantom.APP_ERROR,
                "Could not find INCIDENT_MANAGEMENT type devices configured, can't continue",
            )

        matched_index = None

        names = [x["displayName"] for x in data]

        try:
            matched_index = names.index(inc_man_name)
        except BaseException:
            if self.get_action_identifier() == self.ACTION_ID_TEST_ASSET_CONNECTIVITY:
                self.save_progress(consts.RSASA_ERR_TEST_CONNECTIVITY)
            return self.set_status(
                phantom.APP_ERROR,
                f"Could not find INCIDENT_MANAGEMENT type device named '{config[consts.RSASA_JSON_INCIDENT_MANAGER]}'. Can't continue",
            )

        self._inc_mgnt_id = data[matched_index].get("id")

        if self._inc_mgnt_id is None:
            if self.get_action_identifier() == self.ACTION_ID_TEST_ASSET_CONNECTIVITY:
                self.save_progress(consts.RSASA_ERR_TEST_CONNECTIVITY)
            return self.set_status(
                phantom.APP_ERROR,
                f"Could not get ID of device named '{config[consts.RSASA_JSON_INCIDENT_MANAGER]}'. Can't continue",
            )

        # Asset configuration cannot edit connector state, so the first successful
        # login anchors where this stored credential may be sent on later actions.
        self._state.setdefault(consts.RSASA_JSON_CREDENTIAL_ORIGIN, current_origin)

        return phantom.APP_SUCCESS

    @staticmethod
    def _get_url_origin(url):
        try:
            parsed = urlsplit(url)
            port = parsed.port
        except (TypeError, ValueError):
            return None

        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        if scheme not in {"http", "https"} or not hostname:
            return None

        if port is None:
            port = 443 if scheme == "https" else 80
        hostname = hostname.lower()
        if ":" in hostname:
            hostname = f"[{hostname}]"
        return f"{scheme}://{hostname}:{port}"

    def _logout(self):
        if self._cookies is None:
            return phantom.APP_SUCCESS

        config = self.get_config()

        url = f"{config[consts.RSASA_JSON_URL]}/j_spring_security_logout"

        try:
            self._session.get(
                url,
                verify=config.get(consts.RSASA_JSON_VERIFY_SERVER_CERT, True),
                timeout=consts.RSASA_DEFAULT_REQUEST_TIMEOUT,
            )
        except requests.exceptions.Timeout:
            self.debug_print(consts.RSASA_ERR_SERVER_TIMEOUT)
        except Exception as e:
            self.debug_print(f"Logout failed: {e!s}")

        return phantom.APP_SUCCESS

    def finalize(self):
        self._logout()

        self.save_state(self._state)

        return phantom.APP_SUCCESS

    def _get_http_error_details(self, r):
        if "text/html" in r.headers.get("Content-Type", ""):
            # Try BeautifulSoup
            try:
                soup = BeautifulSoup(r.text, "html.parser")
                return soup.text
            except BaseException:
                pass

        return ""

    def _make_rest_call(self, endpoint, result, params=None, headers=None):
        """Will query the endpoint, parses the response and returns status and data,
        BEWARE data can be None"""

        if params is None:
            params = {}

        if headers is None:
            headers = {}

        # Get the config
        config = self.get_config()

        resp_json = None

        url = f"{self._base_url}{endpoint}"
        if params:
            params.update({"_dc": int(time.time()) * 1000})

        # Make the call
        try:
            r = self._session.get(
                url,
                params=params,
                verify=config.get(consts.RSASA_JSON_VERIFY_SERVER_CERT, True),
                headers=headers,
                timeout=consts.RSASA_DEFAULT_REQUEST_TIMEOUT,
            )
        except requests.exceptions.Timeout:
            return RetVal(
                result.set_status(phantom.APP_ERROR, consts.RSASA_ERR_SERVER_TIMEOUT), resp_json
            )
        except Exception as e:
            return RetVal(
                result.set_status(phantom.APP_ERROR, consts.RSASA_ERR_SERVER_CONNECTION, e),
                resp_json,
            )

        if hasattr(result, "add_debug_data"):
            result.add_debug_data({"r_text": r.text if r else "r is None"})

        if not (200 <= r.status_code <= 399):
            # error
            detail = self._get_http_error_details(r)
            return RetVal(
                result.set_status(
                    phantom.APP_ERROR,
                    f"Call failed with HTTP Code: {r.status_code}. Reason: {r.reason}. Details: {detail}",
                ),
                None,
            )

        # Try a json load
        try:
            resp_json = r.json()
        except BaseException:
            # r.text is guaranteed to be NON None, it will be empty, but not None
            # TODO the error returned is in HTML need to parse it
            return RetVal(
                result.set_status(
                    phantom.APP_ERROR,
                    "Server returned a response that was not a JSON. Please check your credentials",
                ),
                resp_json,
            )

        if not isinstance(resp_json, dict):
            return RetVal(
                result.set_status(
                    phantom.APP_ERROR,
                    f"Server returned an unexpected JSON response type: {type(resp_json).__name__}",
                ),
                None,
            )

        success = resp_json.get("success")

        if success is None:
            return RetVal(
                result.set_status(phantom.APP_ERROR, "Status info not found in response"), resp_json
            )

        if success is not True:
            message = resp_json.get("message", "Not specified")
            self.save_progress(message)
            return RetVal(
                result.set_status(phantom.APP_ERROR, f"Call failed, details: {message}"), resp_json
            )

        return RetVal(phantom.APP_SUCCESS, resp_json)

    def _test_connectivity(self, param):
        """Function that handles the test connectivity action, it is much simpler than other action handlers."""

        # Login and query for the device happens in the initialize function,
        # which calls self._login(...)
        # If everything went fine, _test_connectivity gets called
        # If something went wrong, initialize(...) will return an error
        # and the BaseConnector will not call any actions, so the fact
        # that _test_connectivity got called means everything is fine.
        #
        self.save_progress(f"In action handler for: {self.get_action_identifier()}")
        self.save_progress("Test Connectivity Successful")
        return self.set_status(phantom.APP_SUCCESS, "Test Connectivity Successful")

    def _restart_service(self, param):
        self.save_progress(f"In action handler for: {self.get_action_identifier()}")
        self.debug_print(param)
        action_result = self.add_action_result(phantom.ActionResult(param))
        return action_result.set_status(
            phantom.APP_ERROR,
            "This action has been deprecated. Please use the NetWitness Logs and Packets 'restart device' action instead.",
        )

    def _list_incidents(self, param):
        self.debug_print(param)
        action_result = self.add_action_result(phantom.ActionResult(param))

        max_incidents = param.get("limit", consts.RSASA_DEFAULT_INCIDENT_LIMIT)
        start_time = param.get("start_time")
        end_time = param.get("end_time")

        epoch = datetime.utcfromtimestamp(0)

        end_epoch = 0
        start_epoch = 0
        if start_time or end_time:
            try:
                if start_time:
                    start_epoch = int(
                        (datetime.strptime(start_time, "%Y-%m-%d %H:%M:%S") - epoch).total_seconds()
                        * 1000
                    )
                else:
                    start_epoch = consts.RSASA_DEFAULT_START_TIME

                if end_time:
                    end_epoch = int(
                        (datetime.strptime(end_time, "%Y-%m-%d %H:%M:%S") - epoch).total_seconds()
                        * 1000
                    )
                else:
                    end_epoch = int(time.time() * 1000)

            except ValueError as e:
                return action_result.set_status(phantom.APP_ERROR, str(e))

        ret_val, incidents = self._get_incidents(
            action_result, max_incidents, start_epoch, end_epoch, sort="DESC"
        )

        if not ret_val:
            return ret_val

        action_result.add_data(incidents)
        action_result.set_summary({"num_incidents": len(incidents)})

        return action_result.set_status(phantom.APP_SUCCESS)

    def _list_alerts(self, param):
        self.debug_print(param)
        action_result = self.add_action_result(phantom.ActionResult(param))
        incident_id = param.get("id")
        limit = int(param.get("limit", consts.RSASA_DEFAULT_ALERT_LIMIT))

        ret_val, alerts = self._get_alerts(action_result, incident_id, limit)

        if not ret_val:
            return ret_val

        action_result.add_data(alerts)
        action_result.set_summary({"num_alerts": len(alerts)})

        return action_result.set_status(phantom.APP_SUCCESS)

    def _list_events(self, param):
        self.debug_print(param)
        action_result = self.add_action_result(phantom.ActionResult(param))
        alert_id = param["id"]
        limit = int(param.get("limit", consts.RSASA_DEFAULT_EVENT_LIMIT))

        ret_val, events = self._get_events(action_result, alert_id, limit)

        if not ret_val:
            return ret_val

        for event in events:
            data = event.get("data") or []
            file_data = data[0] if data and isinstance(data[0], dict) else {}
            if file_data.get("filename") and not file_data.get("hash"):
                self._extract_device_and_hash(event)

        action_result.add_data(events)
        action_result.set_summary({"num_events": len(events)})

        for event in events:
            for link in event.get("related_links") or []:
                if link.get("type") == "investigate_original_event" and link.get("url"):
                    event["id"] = link["url"].split("/")[-1]

        return action_result.set_status(phantom.APP_SUCCESS)

    def _get_incidents(self, action_result, limit, start_time, end_time, sort="ASC"):
        """get all incidents in a time range"""

        query_params = {
            "limit": limit,
            "start": 0,
            "sort": f'[{{"property": "created", "direction": "{sort}"}}]',
        }

        if start_time and end_time:
            query_params["filter"] = (
                f'[{{"property": "created", "value": [{start_time}, {end_time}]}}]'
            )

        endpoint = f"/ajax/incidents/{self._inc_mgnt_id}"

        ret_val, data = self._make_rest_call(endpoint, action_result, params=query_params)

        if not ret_val:
            return RetVal(action_result.get_status(), [])

        return RetVal(phantom.APP_SUCCESS, data.get("data"))

    def _get_alerts(self, action_result, incident, limit):
        """get all alerts for an incident"""

        endpoint = f"/ajax/alerts/{self._inc_mgnt_id}"
        query_params = {
            "start": 0,
            "limit": limit if limit is not None else consts.RSASA_DEFAULT_PAGE_SIZE,
            "sort": '[{"property": "alert.timestamp", "direction": "DESC"}]',
        }

        if incident:
            query_params["filter"] = f'[{{"property": "incidentId", "value": "{incident}"}}]'
        else:
            query_params["filter"] = (
                f'[{{"property": "alert.timestamp", "value": [{consts.RSASA_DEFAULT_START_TIME}, {int(time.time()) * 1000}]}}]'
            )

        alerts = []
        page = 1
        total = 0
        while page <= consts.RSASA_MAX_PAGES:
            query_params["page"] = page

            ret_val, data = self._make_rest_call(endpoint, action_result, params=query_params)

            if not ret_val:
                return RetVal(action_result.get_status(), [])

            if not total:
                total = data["total"]

            page_data = data.get("data") or []
            if not page_data:
                break

            alerts += page_data

            len_alerts = len(alerts)
            if len_alerts >= total or (limit and len_alerts >= limit):
                break

            page += 1

        bounds = [bound for bound in (limit, total) if bound]
        if bounds:
            alerts = alerts[: min(bounds)]

        return RetVal(phantom.APP_SUCCESS, alerts)

    def _get_events(self, action_result, alert, limit):
        """get all events for an alert"""

        encoded_alert = quote(str(alert), safe="")
        endpoint = f"/ajax/alerts/events/{self._inc_mgnt_id}/{encoded_alert}"
        query_params = {
            "start": 0,
            "limit": limit if limit is not None else consts.RSASA_DEFAULT_PAGE_SIZE,
            "sort": '[{"property": "timestamp", "direction": "DESC"}]',
        }

        events = []
        page = 1
        total = 0
        while page <= consts.RSASA_MAX_PAGES:
            query_params["page"] = page

            ret_val, data = self._make_rest_call(endpoint, action_result, params=query_params)

            if not ret_val:
                return RetVal(action_result.get_status(), [])

            if not total:
                total = data["total"]

            page_data = data.get("data") or []
            if not page_data:
                break

            events += page_data

            len_events = len(events)
            if len_events >= total or (limit and len_events >= limit):
                break

            page += 1

        bounds = [bound for bound in (limit, total) if bound]
        if bounds:
            events = events[: min(bounds)]

        return RetVal(phantom.APP_SUCCESS, events)

    def _extract_device_and_hash(self, event):
        if not isinstance(event, dict):
            return RetVal(phantom.APP_ERROR, "Could not extract file hash. Event data is invalid.")

        investigate_url = ""
        event_id = ""
        for link in event.get("related_links") or []:
            if not isinstance(link, dict):
                continue
            link_url = link.get("url")
            if (
                link.get("type") == "investigate_original_event"
                and isinstance(link_url, str)
                and link_url
            ):
                investigate_url = f"{self._base_url}{link_url}"
                event_id = link_url.split("/")[-1]

        if not investigate_url or not event_id:
            return RetVal(
                phantom.APP_ERROR, "Could not extract file hash. Could not find investigate URL."
            )

        try:
            r = self._session.get(
                investigate_url,
                verify=self.get_config().get(consts.RSASA_JSON_VERIFY_SERVER_CERT, True),
                timeout=consts.RSASA_DEFAULT_REQUEST_TIMEOUT,
            )
        except requests.exceptions.Timeout:
            return RetVal(phantom.APP_ERROR, consts.RSASA_ERR_SERVER_TIMEOUT)
        except Exception as e:
            return RetVal(phantom.APP_ERROR, f"Unable to connect to server. Error: {e!s}")

        search_token = "deviceName: '"

        if search_token not in r.text:
            return RetVal(phantom.APP_ERROR, "Could not find device ID in response text.")

        device_name_index = re.search(search_token, r.text).end()
        device_name = r.text[device_name_index:].split("'")[0]
        event["device"] = device_name

        data = event.get("data") or []
        file_data = data[0] if data and isinstance(data[0], dict) else {}
        if file_data.get("filename") and not file_data.get("hash"):
            search_token = "deviceId: "

            if search_token not in r.text:
                return RetVal(phantom.APP_ERROR, "Could not find device ID in response text.")

            device_id_index = re.search(search_token, r.text).end()
            device_id = r.text[device_id_index:].split(",")[0]

            url = f"{self._base_url}/investigation/{device_id}/reconstruction/{event_id}/fileview"

            try:
                r = self._session.post(
                    url,
                    data={"ctoken": self._csrf},
                    verify=self.get_config().get(consts.RSASA_JSON_VERIFY_SERVER_CERT, True),
                    timeout=consts.RSASA_DEFAULT_REQUEST_TIMEOUT,
                )
            except requests.exceptions.Timeout:
                return RetVal(phantom.APP_ERROR, consts.RSASA_ERR_SERVER_TIMEOUT)
            except Exception as e:
                return RetVal(phantom.APP_ERROR, f"Unable to connect to server. Error: {e!s}")

            try:
                response_json = r.json()
            except ValueError:
                return RetVal(phantom.APP_ERROR, "Could not parse file metadata response.")

            if not isinstance(response_json, dict):
                return RetVal(phantom.APP_ERROR, "Could not parse file metadata response.")

            response_data = response_json.get("data") or {}
            if not isinstance(response_data, dict):
                return RetVal(phantom.APP_ERROR, "Could not parse file metadata response.")

            file_list = response_data.get("fileList") or []
            if (
                not isinstance(file_list, list)
                or not file_list
                or not isinstance(file_list[0], list)
            ):
                return RetVal(phantom.APP_ERROR, "Could not find file metadata in response.")

            for entry in file_list[0]:
                if not isinstance(entry, str):
                    continue

                hashes = {}
                for part in entry.split(","):
                    label, separator, value = part.partition(":")
                    if separator:
                        hashes[label.strip().upper()] = value.strip()

                md5 = hashes.get("MD5")
                sha1 = hashes.get("SHA1")
                if md5 and re.fullmatch(r"[0-9a-fA-F]{32}", md5):
                    event["fileHash"] = event["fileHashMd5"] = md5
                if sha1 and re.fullmatch(r"[0-9a-fA-F]{40}", sha1):
                    event["fileHashSha1"] = sha1

    def _set_sdi(self, default_id, input_dict):
        if "source_data_identifier" in input_dict:
            del input_dict["source_data_identifier"]

        input_dict["source_data_identifier"] = self._create_dict_hash(input_dict)

        return phantom.APP_SUCCESS

    def _get_fips_enabled(self):
        try:
            from phantom_common.install_info import is_fips_enabled
        except ImportError:
            return False

        fips_enabled = is_fips_enabled()
        if fips_enabled:
            self.debug_print("FIPS is enabled")
        else:
            self.debug_print("FIPS is not enabled")
        return fips_enabled

    def _create_dict_hash(self, input_dict):
        input_dict_str = None

        if not input_dict:
            return None

        try:
            input_dict_str = json.dumps(input_dict, sort_keys=True)
        except Exception as e:
            self.debug_print("Handled exception in _create_dict_hash", e)
            return None

        fips_enabled = self._get_fips_enabled()
        if not fips_enabled:
            return hashlib.md5(input_dict_str.encode()).hexdigest()

        return hashlib.sha256(input_dict_str.encode()).hexdigest()

    def _parse_results(self, action_result, param, results):
        container_count = consts.RSASA_DEFAULT_CONTAINER_COUNT

        if param:
            container_count = param.get(
                phantom.APP_JSON_CONTAINER_COUNT, consts.RSASA_DEFAULT_CONTAINER_COUNT
            )

        total_results = len(results)
        results = results[:container_count]
        failed = total_results - len(results)

        for i, result in enumerate(results):
            container = result.get("container")

            if not container:
                failed += 1
                continue

            self.send_progress(f"Saving Container # {i + 1}")

            try:
                (ret_val, message, container_id) = self.save_container(container)
            except Exception as e:
                self.debug_print("Handled Exception while saving container", e)
                failed += 1
                continue

            self.debug_print(
                f"save_container returns, value: {ret_val}, reason: {message}, id: {container_id}"
            )

            if phantom.is_fail(ret_val):
                self.save_progress(message)
                message = "Failed to add Container for id: {}, error msg: {}".format(
                    container.get("source_data_identifier", "N/A"), message
                )
                self.debug_print(message)
                failed += 1
                continue

            if not container_id:
                message = "save_container did not return a container_id"
                self.debug_print(message)
                failed += 1
                continue

            artifacts = result.get("artifacts")
            if not artifacts:
                continue

            len_artifacts = len(artifacts)

            incident_failed = False
            for j, artifact in enumerate(artifacts):
                if not artifact:
                    incident_failed = True
                    continue

                # add the container id to the artifact
                artifact["container_id"] = container_id
                self._set_sdi(j, artifact)

                # if it is the last artifact of the last container
                if (j + 1) == len_artifacts:
                    # mark it such that active playbooks get executed
                    artifact["run_automation"] = True

                try:
                    ret_val, status_string, artifact_id = self.save_artifact(artifact)
                except Exception as e:
                    self.debug_print("Handled Exception while saving artifact", e)
                    incident_failed = True
                    continue
                self.debug_print(
                    f"save_artifact returns, value: {ret_val}, reason: {status_string}, id: {artifact_id}"
                )
                if phantom.is_fail(ret_val) or not artifact_id:
                    incident_failed = True

            if incident_failed:
                failed += 1

        return failed

    def _get_time_range(self):
        # function to separate on poll and poll now
        config = self.get_config()
        last_time = self._state.get(consts.RSASA_JSON_LAST_DATE_TIME)
        utc_now = datetime.utcnow()
        end_time = calendar.timegm(utc_now.timetuple()) * 1000

        if self.is_poll_now():
            dt_diff = utc_now - timedelta(days=int(config[consts.RSASA_JSON_POLL_NOW_DAYS]))
            start_time = calendar.timegm(dt_diff.timetuple())
            return (start_time * 1000, end_time)
        elif self._state.get("first_run", True):
            self._state["first_run"] = False
            dt_diff = utc_now - timedelta(days=int(config[consts.RSASA_JSON_SCHEDULED_POLL_DAYS]))
            start_time = calendar.timegm(dt_diff.timetuple())
            return (start_time * 1000, end_time)
        elif last_time is not None:
            try:
                start_time = int(last_time)
            except (TypeError, ValueError):
                self.debug_print("Discarding invalid poll checkpoint")
            else:
                if 0 <= start_time <= end_time:
                    return (start_time, end_time)
                self.debug_print("Discarding out-of-range poll checkpoint")

        # treat it as the same days past as first run
        dt_diff = utc_now - timedelta(days=int(config[consts.RSASA_JSON_SCHEDULED_POLL_DAYS]))
        start_time = calendar.timegm(dt_diff.timetuple())
        return (start_time * 1000, end_time)

    def _on_poll(self, param):
        action_result = self.add_action_result(phantom.ActionResult(param))

        config = self.get_config()

        # Get the maximum number of tickets that we can poll, same as container count
        if self.is_poll_now():
            try:
                max_containers = int(param[phantom.APP_JSON_CONTAINER_COUNT])
            except BaseException:
                return action_result.set_status(phantom.APP_ERROR, "Invalid Container count")

        else:
            max_containers = config["max_incidents"]

        was_first_run = self._state.get("first_run", True)
        previous_checkpoint = self._state.get(consts.RSASA_JSON_LAST_DATE_TIME)
        start_time, end_time = self._get_time_range()

        self.save_progress(
            "Getting incident IDs generated\nFrom: {}\nTo: {}".format(
                time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start_time / 1000)),
                time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(end_time / 1000)),
            )
        )

        # get the incidents
        ret_val, incidents = self._get_incidents(
            action_result, max_containers, start_time, end_time
        )

        if phantom.is_fail(ret_val):
            return action_result.get_status()

        if not incidents:
            return action_result.set_status(phantom.APP_SUCCESS, consts.RSASA_NO_INCIDENTS)

        for incident in incidents:
            ret_val, alerts = self._get_alerts(action_result, incident.get("id"), 0)

            incident["alerts"] = alerts

            if phantom.is_fail(ret_val):
                self.debug_print(f"get alert failed with: {action_result.get_message()}")

            for alert in alerts:
                ret_val, events = self._get_events(action_result, alert.get("id"), 0)

                alert["events"] = events

                if phantom.is_fail(ret_val):
                    self.debug_print(f"get event failed with: {action_result.get_message()}")

                for event in events:
                    self._extract_device_and_hash(event)

        self.save_progress(f"Got {len(incidents)} incidents")

        results = pi.parse_incidents(incidents, self)
        failed_saves = self._parse_results(action_result, param, results)

        if not self.is_poll_now():
            if failed_saves:
                self._state["first_run"] = was_first_run
                if previous_checkpoint is None:
                    self._state.pop(consts.RSASA_JSON_LAST_DATE_TIME, None)
                else:
                    self._state[consts.RSASA_JSON_LAST_DATE_TIME] = previous_checkpoint
                self.debug_print(
                    f"{failed_saves} incident(s) were not durably saved; checkpoint was not advanced"
                )
            elif len(incidents) == int(max_containers):
                try:
                    incident_time = int(incidents[-1]["created"])
                except (KeyError, TypeError, ValueError):
                    incident_time = end_time
                self._state[consts.RSASA_JSON_LAST_DATE_TIME] = min(
                    max(incident_time + 1, start_time), end_time + 1
                )
            else:
                self._state[consts.RSASA_JSON_LAST_DATE_TIME] = end_time + 1

        # blank line to update the last status message
        self.send_progress("")

        if failed_saves:
            return action_result.set_status(
                phantom.APP_ERROR,
                f"Failed to durably save {failed_saves} of {len(results)} incidents; checkpoint not advanced",
            )

        return action_result.set_status(phantom.APP_SUCCESS)

    def _list_devices(self, param):
        self.debug_print(param)
        action_result = self.add_action_result(phantom.ActionResult(param))

        endpoint = "/common/devices"

        query_params = {"page": 1, "start": 0, "limit": 0}

        ret_val, data = self._make_rest_call(endpoint, action_result, params=query_params)

        if not ret_val:
            return ret_val

        devices = data.get("data")

        if not isinstance(devices, list) or not devices:
            return action_result.set_status(phantom.APP_ERROR, consts.RSASA_ERR_NO_DEVICES)

        action_result.add_data(devices)
        action_result.set_summary({"num_devices": len(devices)})

        return action_result.set_status(phantom.APP_SUCCESS)

    def handle_action(self, param):
        action = self.get_action_identifier()
        ret_val = phantom.APP_SUCCESS

        if action == self.ACTION_ID_TEST_ASSET_CONNECTIVITY:
            ret_val = self._test_connectivity(param)
        elif action == self.ACTION_ID_RESTART_SERVICE:
            ret_val = self._restart_service(param)
        elif action == self.ACTION_ID_LIST_INCIDENTS:
            ret_val = self._list_incidents(param)
        elif action == self.ACTION_ID_LIST_DEVICES:
            ret_val = self._list_devices(param)
        elif action == self.ACTION_ID_LIST_ALERTS:
            ret_val = self._list_alerts(param)
        elif action == self.ACTION_ID_LIST_EVENTS:
            ret_val = self._list_events(param)
        elif action == self.ACTION_ID_ON_POLL:
            ret_val = self._on_poll(param)

        return ret_val


if __name__ == "__main__":
    # Imports
    import sys

    # import pudb
    # Breakpoint at runtime
    # pudb.set_trace()
    # The first param is the input json file
    with open(sys.argv[1]) as f:
        # Load the input json file
        in_json = f.read()
        in_json = json.loads(in_json)
        print(json.dumps(in_json, indent=4))

        # Create the connector class object
        connector = RSASAConnector()

        # Se the member vars
        connector.print_progress_message = True

        # Call BaseConnector::_handle_action(...) to kickoff action handling.
        ret_val = connector._handle_action(json.dumps(in_json), None)

        # Dump the return value
        print(ret_val)

    sys.exit(0)
