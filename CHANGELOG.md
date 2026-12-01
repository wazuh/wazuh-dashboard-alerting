## [v5.0.0]

### Added

| Issue | Comment |
| ----- | ------- |
| [#13](https://github.com/wazuh/wazuh-dashboard-alerting/issues/13) | Added debounce to Document Level Query text inputs |
| [#31](https://github.com/wazuh/wazuh-dashboard-alerting/issues/31) | Added the "Active Response" monitor type |
| [#9436](https://github.com/wazuh/wazuh-dashboard-plugins/issues/9436) | Added a Create monitor preset, opened from a notification channel, that sends new high and critical findings to that channel |

### Changed

| Issue | Comment |
| ----- | ------- |
| [#3](https://github.com/wazuh/wazuh-dashboard-alerting/issues/3) | Changed category in the side menu to `Explore` |
| [#20](https://github.com/wazuh/wazuh-dashboard-alerting/issues/20) | Support `date` and `ip` type fields in document level queries |
| [#17](https://github.com/wazuh/wazuh-dashboard-alerting/issues/17) | Hide "Add active response" button for all monitor types except "Per document monitor" / Do not auto-load notification form when adding a trigger |
| [#83](https://github.com/wazuh/wazuh-dashboard-alerting/issues/83) | Hide the monitors owned by the Ruleset management plugin (`security_analytics`) in the monitors table |
| [#87](https://github.com/wazuh/wazuh-dashboard-alerting/issues/87) | Hide `Destinations` tab |
| [#86](https://github.com/wazuh/wazuh-dashboard-alerting/issues/86) | Hide `Document findings` tab in Active Response and Per document monitor details |
| [#186](https://github.com/wazuh/wazuh-dashboard-alerting/issues/186) | Allow selecting multiple indices in Active Response and Per document monitors, and watch every findings category in the findings preset |
| [#9451](https://github.com/wazuh/wazuh-dashboard-plugins/issues/9451) | Include the finding title, severity, endpoint, user, source and a link to the finding in the default message of Per document and Active response monitors over findings, and offer these and the other fields of the monitor indices as variables in the message editor |
| [wazuh-dashboard#1779](https://github.com/wazuh/wazuh-dashboard/issues/1779) | Changed the Node.js version used for development and CI from `22.22.0` to `22.23.4` |
| [wazuh-dashboard#1816](https://github.com/wazuh/wazuh-dashboard/issues/1816) | Aligned dependency versions with 4.x |

### Fixed

| Issue | Comment |
| ----- | ------- |
| [#21](https://github.com/wazuh/wazuh-dashboard-alerting/issues/21) | Fixed request execution in Extraction Query Editor |
| [#71](https://github.com/wazuh/wazuh-dashboard-alerting/issues/71) | Fixed duplicated button in Monitors list |
| [#136](https://github.com/wazuh/wazuh-dashboard-alerting/issues/136) | Fixed misleading index pattern hint in the Create Monitor index field for document level monitors |
| [#189](https://github.com/wazuh/wazuh-dashboard-alerting/issues/189) | Fixed the empty History chart and the trigger bar errors in the monitor details, and hid the Document column of the alerts when alerting findings are not stored |
| [#188](https://github.com/wazuh/wazuh-dashboard-alerting/issues/188) | Fixed the Per document and Active Response monitor preview, which listed no document findings |
| [#9465](https://github.com/wazuh/wazuh-dashboard-plugins/issues/9465) | Fixed the "Add trigger" button and other buttons of the monitor form ignoring the first click while a document level query field has focus |

## Prior versions

