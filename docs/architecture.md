\# Mini SOC Architecture



\## Environment



\### Windows Physical Host

\- Sysmon

\- Wazuh Agent



\### Ubuntu Server Virtual Machine

\- Wazuh Manager

\- Wazuh Indexer

\- Wazuh Dashboard



\## Event Flow



1\. Windows generates system events.

2\. Sysmon records monitored activities.

3\. Wazuh Agent collects configured events.

4\. Events are forwarded to Ubuntu Server.

5\. Wazuh Manager evaluates security rules.

6\. Wazuh Indexer stores searchable data.

7\. Wazuh Dashboard displays alerts.



\## Architecture Diagram



Windows Host

&#x20;    |

&#x20;    v

&#x20;  Sysmon

&#x20;    |

&#x20;    v

&#x20;Wazuh Agent

&#x20;    |

&#x20;    v

&#x20;Ubuntu Server

&#x20;    |

&#x20;    v

&#x20;Wazuh Manager

&#x20;    |

&#x20;    v

&#x20;Wazuh Indexer

&#x20;    |

&#x20;    v

&#x20;Wazuh Dashboard

