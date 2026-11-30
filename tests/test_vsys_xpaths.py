import pytest

from panos import device
from panos import firewall
from panos import network
from panos import objects
from panos import panorama
from panos import policies


def _check(obj, vsys, with_pano, chk_import=False):
    if chk_import:
        func = "xpath_import_base"
    else:
        func = "xpath"
    fw = firewall.Firewall("127.0.0.1", "admin", "admin", serial="01234567890")
    fw.vsys = vsys
    fw.add(obj)

    if with_pano:
        pano = panorama.Panorama("127.0.0.1", "admin2", "admin2")
        pano.add(fw)

    expected = getattr(obj, func)()

    fw.remove(obj)
    fw.vsys = None
    vsys = device.Vsys(vsys or "vsys1")
    fw.add(vsys)
    vsys.add(obj)

    result = getattr(obj, func)()

    assert expected == result


@pytest.mark.parametrize("vsys", [None, "vsys1", "vsys3"])
@pytest.mark.parametrize("with_pano", [False, True])
def test_xpath_for_vsys_root(vsys, with_pano):
    obj = network.Zone("myzone")
    _check(obj, vsys, with_pano)


@pytest.mark.parametrize("vsys", [None, "vsys1", "vsys3"])
@pytest.mark.parametrize("with_pano", [False, True])
def test_xpath_for_device_root(vsys, with_pano):
    obj = device.SystemSettings(hostname="example")
    _check(obj, vsys, with_pano)


@pytest.mark.parametrize("vsys", [None, "vsys1", "vsys3"])
@pytest.mark.parametrize("with_pano", [False, True])
def test_xpath_for_mgtconfig_root(vsys, with_pano):
    obj = device.Administrator("newadmin")
    _check(obj, vsys, with_pano)


@pytest.mark.parametrize("vsys", [None, "vsys1", "vsys3"])
@pytest.mark.parametrize("with_pano", [False, True])
@pytest.mark.parametrize(
    "obj",
    [
        network.EthernetInterface("ethernet1/3", "layer3"),
        network.Layer3Subinterface("ethernet1/4.42", 42),
        network.Layer2Subinterface("ethernet1/4.420", 420),
        network.VirtualRouter("someroute"),
        network.VirtualWire("tripwire"),
        network.Vlan("myvlan"),
    ],
)
def test_xpath_import(vsys, with_pano, obj):
    _check(obj, vsys, with_pano, True)


def test_vsys_xpath_unchanged():
    expected = (
        "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys3']"
    )
    c = firewall.Firewall("127.0.0.1", "admin", "admin")
    c.vsys = "vsys3"

    assert expected == c.xpath_vsys()

    c.vsys = None
    vsys = device.Vsys("vsys3")
    c.add(vsys)

    assert expected == vsys.xpath_vsys()

    zone = network.Zone("myzone")
    vsys.add(zone)

    assert expected == zone.xpath_vsys()


def test_device_group_xpath_unchanged():
    expected = "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='somegroup']/address/entry[@name='intnet']"
    pano = panorama.Panorama("127.0.0.1")
    dg = panorama.DeviceGroup("somegroup")
    ao = objects.AddressObject("intnet", "192.168.0.0/16")
    pano.add(dg)
    dg.add(ao)

    assert expected == ao.xpath()


@pytest.mark.parametrize("vsys", ["vsys1", "vsys3"])
def test_pbf_firewall_rulebase_xpath(vsys):
    """Include the local firewall rulebase for each virtual system."""
    fw = firewall.Firewall("127.0.0.1")
    fw.vsys = vsys
    fw._version_info = (10, 0, 0)
    rb = fw.add(policies.Rulebase())
    rule = rb.add(policies.PolicyBasedForwarding("example-pbf"))

    expected = (
        "/config/devices/entry[@name='localhost.localdomain']"
        "/vsys/entry[@name='{0}']/rulebase/pbf/rules".format(vsys)
    )
    assert rule.xpath_short() == expected
    assert rule.xpath() == expected + "/entry[@name='example-pbf']"


@pytest.mark.parametrize(
    "rulebase_cls, rulebase_path",
    [
        (policies.PreRulebase, "pre-rulebase"),
        (policies.PostRulebase, "post-rulebase"),
    ],
)
def test_pbf_device_group_rulebase_xpath(rulebase_cls, rulebase_path):
    """Include the selected Panorama device-group rulebase."""
    pano = panorama.Panorama("127.0.0.1")
    pano._version_info = (10, 0, 0)
    dg = pano.add(panorama.DeviceGroup("example-dg"))
    rb = dg.add(rulebase_cls())
    rule = rb.add(policies.PolicyBasedForwarding("example-pbf"))

    expected = (
        "/config/devices/entry[@name='localhost.localdomain']"
        "/device-group/entry[@name='example-dg']"
        "/{0}/pbf/rules".format(rulebase_path)
    )
    assert rule.xpath_short() == expected
    assert rule.xpath() == expected + "/entry[@name='example-pbf']"
