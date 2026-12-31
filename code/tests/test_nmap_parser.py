from scanner.utils.nmap_parser import parse_nmap_xml


SAMPLE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="02:42:ac:12:00:02" addrtype="mac"/>
    <address addr="172.18.0.2" addrtype="ipv4"/>
    <hostnames>
      <hostname name="juice-shop" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="3000">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Node.js Express framework" version="4.18" extrainfo="Juice Shop" method="probed" conf="10"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="down" reason="no-response"/>
    <address addr="172.18.0.99" addrtype="ipv4"/>
  </host>
</nmaprun>
"""


def test_parse_nmap_xml_extracts_hosts_and_services():
    parsed = parse_nmap_xml(SAMPLE_XML)

    assert len(parsed) == 2
    assert parsed[0] == {
        "ip": "172.18.0.2",
        "hostname": "juice-shop",
        "state": "up",
        "services": [
            {
                "port": 3000,
                "protocol": "tcp",
                "state": "open",
                "service": "http",
                "product": "Node.js Express framework",
                "version": "4.18",
                "extra_info": "Juice Shop",
                "method": "probed",
                "confidence": "10",
            }
        ],
    }
    assert parsed[1] == {
        "ip": "172.18.0.99",
        "hostname": None,
        "state": "down",
        "services": [],
    }
