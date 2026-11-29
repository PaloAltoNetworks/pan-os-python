# Copyright (c) 2014, Palo Alto Networks
#
# Permission to use, copy, modify, and/or distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
try:
    from unittest import mock
except ImportError:
    import mock
import random
import ssl
import unittest
import uuid
import xml.etree.ElementTree as ET

import pan.xapi
import panos.base as Base
import panos.errors as Err
import panos.firewall
import panos.network
import panos.panorama

OBJECT_NAME = "MyObjectName"
VSYS = "vsys1"


class TestPanObject(unittest.TestCase):
    def setUp(self):
        self.obj = Base.PanObject(OBJECT_NAME)

    def verify_object(self, obj, **kwargs):
        self.assertEqual(kwargs.get("name", None), obj.name)
        self.assertEqual(kwargs.get("children", []), obj.children)
        self.assertEqual(kwargs.get("parent", None), obj.parent)

    def test_create_with_name(self):
        self.obj = Base.PanObject(OBJECT_NAME)

        self.verify_object(self.obj, name=OBJECT_NAME)

    def test_create_without_name(self):
        self.obj = Base.PanObject()

        self.verify_object(self.obj)

    def test_str_of_object_with_name(self):
        self.assertEqual(OBJECT_NAME, str(self.obj))

    def test_str_of_object_without_name(self):
        self.obj = Base.PanObject()

        self.assertEqual("None", str(self.obj))

    def test_has_callable_variables(self):
        self.assertTrue(callable(self.obj.variables))

    def test_property_vsys_without_parent(self):
        self.assertIsNone(self.obj.vsys)

    def test_property_vsys_with_parent(self):
        self.obj.parent = mock.Mock(vsys=VSYS)

        self.assertEqual(VSYS, self.obj.vsys)

    def test_property_vsys_raises_error(self):
        self.assertRaises(Err.PanDeviceError, setattr, self.obj, "vsys", "foo")

    def test_property_uid(self):
        expected = OBJECT_NAME

        ret_val = self.obj.uid

        self.assertEqual(expected, ret_val)

    def test_add_without_children(self):
        CHILD_NAME = "child"
        child = Base.PanObject(CHILD_NAME)

        ret_value = self.obj.add(child)

        self.assertEqual(child, ret_value)
        self.verify_object(
            self.obj,
            name=OBJECT_NAME,
            children=[
                child,
            ],
        )
        self.verify_object(child, name=CHILD_NAME, parent=self.obj)

    def test_add_with_children(self):
        CHILD1_NAME = "FirstChild"
        child1 = Base.PanObject(CHILD1_NAME)
        child1.parent = self.obj

        self.obj.children = [
            child1,
        ]

        CHILD2_NAME = "SecondChild"
        child2 = Base.PanObject(CHILD2_NAME)

        ret_val = self.obj.add(child2)

        self.assertEqual(child2, ret_val)
        self.verify_object(self.obj, name=OBJECT_NAME, children=[child1, child2])
        self.verify_object(child1, name=CHILD1_NAME, parent=self.obj)
        self.verify_object(child2, name=CHILD2_NAME, parent=self.obj)

    def test_insert_without_children(self):
        CHILD_NAME = "Child"
        child = Base.PanObject(CHILD_NAME)

        ret_val = self.obj.insert(0, child)

        self.assertEqual(child, ret_val)
        self.verify_object(
            self.obj,
            name=OBJECT_NAME,
            children=[
                child,
            ],
        )
        self.verify_object(child, name=CHILD_NAME, parent=self.obj)

    def test_insert_with_children(self):
        CHILD1_NAME = "FirstChild"
        child1 = Base.PanObject(CHILD1_NAME)
        child1.parent = self.obj

        CHILD3_NAME = "ThirdChild"
        child3 = Base.PanObject(CHILD3_NAME)
        child3.parent = self.obj

        self.obj.children = [child1, child3]

        CHILD2_NAME = "SecondChild"
        child2 = Base.PanObject(CHILD2_NAME)

        ret_val = self.obj.insert(1, child2)

        self.assertEqual(child2, ret_val)
        self.verify_object(
            self.obj, name=OBJECT_NAME, children=[child1, child2, child3]
        )
        self.verify_object(child1, name=CHILD1_NAME, parent=self.obj)
        self.verify_object(child2, name=CHILD2_NAME, parent=self.obj)
        self.verify_object(child3, name=CHILD3_NAME, parent=self.obj)

    def test_extend_without_children(self):
        CHILD1_NAME = "FirstChild"
        child1 = Base.PanObject(CHILD1_NAME)

        CHILD2_NAME = "SecondChild"
        child2 = Base.PanObject(CHILD2_NAME)

        children = [child1, child2]

        ret_val = self.obj.extend(children)

        self.assertIsNone(ret_val)
        self.verify_object(self.obj, name=OBJECT_NAME, children=children)
        self.verify_object(child1, name=CHILD1_NAME, parent=self.obj)
        self.verify_object(child2, name=CHILD2_NAME, parent=self.obj)

    def test_extend_with_children(self):
        CHILD1_NAME = "FirstChild"
        child1 = Base.PanObject(CHILD1_NAME)
        child1.parent = self.obj

        self.obj.children = [
            child1,
        ]

        CHILD2_NAME = "SecondChild"
        child2 = Base.PanObject(CHILD2_NAME)

        CHILD3_NAME = "ThirdChild"
        child3 = Base.PanObject(CHILD3_NAME)

        new_children = [child2, child3]
        all_children = [child1, child2, child3]

        ret_val = self.obj.extend(new_children)

        self.assertIsNone(ret_val)
        self.verify_object(self.obj, name=OBJECT_NAME, children=all_children)
        self.verify_object(child1, name=CHILD1_NAME, parent=self.obj)
        self.verify_object(child2, name=CHILD2_NAME, parent=self.obj)
        self.verify_object(child3, name=CHILD3_NAME, parent=self.obj)

    def test_pop(self):
        CHILD_NAME = "Child"
        child = Base.PanObject(CHILD_NAME)
        child.parent = self.obj

        self.obj.children = [
            child,
        ]

        ret_val = self.obj.pop(0)

        self.assertEqual(child, ret_val)
        self.verify_object(self.obj, name=OBJECT_NAME)
        self.verify_object(child, name=CHILD_NAME)

    def test_pop_raises_error(self):
        """An invalid index should raise IndexError."""
        self.assertRaises(IndexError, self.obj.pop, 0)

    def test_remove(self):
        CHILD1_NAME = "Child1"
        child1 = Base.PanObject(CHILD1_NAME)
        child1.parent = self.obj

        CHILD2_NAME = "Child2"
        child2 = Base.PanObject(CHILD2_NAME)
        child2.parent = self.obj

        self.obj.children = [child1, child2]

        ret_val = self.obj.remove(child2)

        self.assertIsNone(ret_val)
        self.verify_object(
            self.obj,
            name=OBJECT_NAME,
            children=[
                child1,
            ],
        )
        self.verify_object(child1, name=CHILD1_NAME, parent=self.obj)
        self.verify_object(child2, name=CHILD2_NAME)

    def test_remove_raises_error(self):
        """An invalid child should raise ValueError."""
        CHILD1_NAME = "Child1"
        child1 = Base.PanObject(CHILD1_NAME)
        child1.parent = self.obj

        CHILD2_NAME = "Child2"
        child2 = Base.PanObject(CHILD2_NAME)

        self.obj.children = [
            child1,
        ]

        self.assertRaises(ValueError, self.obj.remove, child2)

    def test_remove_by_name_when_find_returns_index(self):
        CHILD_NAME = "MyChild"
        self.obj.children = [1, 2, 3]

        INDEX_VALUE = 4
        self.obj.find_index = mock.Mock(return_value=INDEX_VALUE)

        POP_RETURN_VALUE = "foo"
        self.obj.pop = mock.Mock(return_value=POP_RETURN_VALUE)

        ret_val = self.obj.remove_by_name(CHILD_NAME, None)

        self.assertEqual(POP_RETURN_VALUE, ret_val)
        self.obj.find_index.assert_called_once_with(CHILD_NAME, None)
        self.obj.pop.assert_called_once_with(INDEX_VALUE)

    def test_remove_by_name_when_find_returns_none(self):
        CHILD_NAME = "foo"
        self.obj.children = ["a", "b", "c"]

        self.obj.find_index = mock.Mock(return_value=None)

        ret_val = self.obj.remove_by_name(CHILD_NAME, None)

        self.assertIsNone(ret_val)
        self.obj.find_index.assert_called_once_with(CHILD_NAME, None)

    # Skipping removeall

    # Skipping xpath_nosuffix

    # Skipping xpath_short

    def test_xpath_vsys_without_parent(self):
        ret_val = self.obj.xpath_vsys()

        self.assertIsNone(ret_val)

    def test_xpath_vsys_with_parent(self):
        expected_value = "foo"
        spec = {
            "xpath_vsys.return_value": expected_value,
        }
        self.obj.parent = mock.Mock(**spec)

        ret_val = self.obj.xpath_vsys()

        self.assertEqual(expected_value, ret_val)
        self.obj.parent.xpath_vsys.assert_called_once_with()

    def test_xpath_panorama_without_parent(self):
        ret_val = self.obj.xpath_panorama()

        self.assertIsNone(ret_val)

    def test_xpath_panorama_with_parent(self):
        expected_value = "foo"
        spec = {
            "xpath_panorama.return_value": expected_value,
        }
        self.obj.parent = mock.Mock(**spec)

        ret_val = self.obj.xpath_panorama()

        self.assertEqual(expected_value, ret_val)
        self.obj.parent.xpath_panorama.assert_called_once_with()

    # Skip element()

    @mock.patch("panos.base.ET")
    def test_element_str(self, m_ET):
        Element_Value = 42
        self.obj.element = mock.Mock(return_value=Element_Value)

        Tostring_Value = "42"
        spec = {
            "tostring.return_value": Tostring_Value,
        }
        m_ET.configure_mock(**spec)

        ret_val = self.obj.element_str()

        self.assertEqual(Tostring_Value, ret_val)
        self.obj.element.assert_called_once_with()
        m_ET.tostring.assert_called_once_with(Element_Value, encoding="utf-8")

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    @mock.patch("panos.base.ET")
    def test_root_element_with_entry_suffix(self, m_ET, m_uid):
        self.obj.SUFFIX = Base.ENTRY
        Uid = "uid"
        expected = "Value"

        spec = {
            "Element.return_value": expected,
        }
        m_ET.configure_mock(**spec)
        m_uid.return_value = Uid

        ret_val = self.obj._root_element()

        self.assertEqual(expected, ret_val)
        m_ET.Element.assert_called_once_with("entry", {"name": Uid})

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    @mock.patch("panos.base.ET")
    def test_root_element_with_member_suffix(self, m_ET, m_uid):
        self.obj.SUFFIX = Base.MEMBER
        Uid = "uid"
        expected = mock.Mock(text=Uid)

        spec = {
            "Element.return_value": mock.Mock(),
        }
        m_ET.configure_mock(**spec)
        m_uid.return_value = Uid

        ret_val = self.obj._root_element()

        self.assertEqual(Uid, ret_val.text)
        m_ET.Element.assert_called_once_with("member")

    @mock.patch("panos.base.ET")
    def test_root_element_with_none_suffix_no_slashes(self, m_ET):
        self.obj.SUFFIX = None

        expected_tag = "baz"
        full_path = expected_tag
        self.obj.XPATH = full_path

        expected_value = "42"
        spec = {
            "Element.return_value": expected_value,
        }
        m_ET.configure_mock(**spec)

        ret_val = self.obj._root_element()

        self.assertEqual(expected_value, ret_val)
        m_ET.Element.assert_called_once_with(expected_tag)

    @mock.patch("panos.base.ET")
    def test_root_element_with_none_suffix_multiple_slashes(self, m_ET):
        self.obj.SUFFIX = None

        expected_tag = "baz"
        full_path = "/foo/bar/baz"
        self.obj.XPATH = full_path

        expected_value = "42"
        spec = {
            "Element.return_value": expected_value,
        }
        m_ET.configure_mock(**spec)

        ret_val = self.obj._root_element()

        self.assertEqual(expected_value, ret_val)
        m_ET.Element.assert_called_once_with(expected_tag)

    # Skip _subelements

    def test_check_child_methods_for_name_not_in_childmethods(self):
        spec = {
            "_check_child_methods.return_value": None,
        }
        for x in range(3):
            m = mock.Mock(**spec)
            self.obj.children.append(m)

        Method = str(uuid.uuid4()).replace("-", "_")

        ret_val = self.obj._check_child_methods(Method)

        self.assertIsNone(ret_val)
        for c in self.obj.children:
            c._check_child_methods.assert_called_once_with(Method)

    def test_check_child_methods_for_name_in_childmethods(self):
        spec = {
            "_check_child_methods.return_value": None,
        }
        for x in range(3):
            m = mock.Mock(**spec)
            self.obj.children.append(m)

        Method = str(uuid.uuid4()).replace("-", "_")
        self.obj.CHILDMETHODS += (Method,)
        setattr(self.obj, "child_{0}".format(Method), mock.Mock())

        ret_val = self.obj._check_child_methods(Method)

        self.assertIsNone(ret_val)
        m = getattr(self.obj, "child_{0}".format(Method))
        m.assert_called_once_with()
        for c in self.obj.children:
            c._check_child_methods.assert_called_once_with(Method)

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    def test_apply_with_ha_sync(self, m_uid):
        PanDeviceId = "42"
        PanDeviceXpath = "path"
        PanDeviceElementStr = "element string"

        spec = {
            "id": PanDeviceId,
        }
        m_panos = mock.Mock(**spec)
        self.obj.nearest_pandevice = mock.Mock(return_value=m_panos)
        self.obj.xpath = mock.Mock(return_value=PanDeviceXpath)
        self.obj.element_str = mock.Mock(return_value=PanDeviceElementStr)
        m_uid.return_value = "uid"
        for x in range(3):
            child = mock.Mock(**spec)
            self.obj.children.append(child)

        ret_val = self.obj.apply()

        self.assertIsNone(ret_val)
        m_panos.set_config_changed.assert_called_once_with()
        m_panos.active().xapi.edit.assert_called_once_with(
            PanDeviceXpath,
            PanDeviceElementStr,
            retry_on_peer=self.obj.HA_SYNC,
        )
        self.obj.xpath.assert_called_once_with()
        self.obj.element_str.assert_called_once_with()
        for c in self.obj.children:
            c._check_child_methods.assert_called_once_with("apply")

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    def test_apply_without_ha_sync(self, m_uid):
        PanDeviceId = "42"
        PanDeviceXpath = "path"
        PanDeviceElementStr = "element string"

        self.obj.HA_SYNC = False

        spec = {
            "id": PanDeviceId,
        }
        m_panos = mock.Mock(**spec)
        self.obj.nearest_pandevice = mock.Mock(return_value=m_panos)
        self.obj.xpath = mock.Mock(return_value=PanDeviceXpath)
        self.obj.element_str = mock.Mock(return_value=PanDeviceElementStr)
        m_uid.return_value = "uid"
        for x in range(3):
            child = mock.Mock(**spec)
            self.obj.children.append(child)

        ret_val = self.obj.apply()

        self.assertIsNone(ret_val)
        m_panos.set_config_changed.assert_called_once_with()
        m_panos.xapi.edit.assert_called_once_with(
            PanDeviceXpath,
            PanDeviceElementStr,
            retry_on_peer=self.obj.HA_SYNC,
        )
        self.obj.xpath.assert_called_once_with()
        self.obj.element_str.assert_called_once_with()
        for c in self.obj.children:
            c._check_child_methods.assert_called_once_with("apply")

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    def test_create_with_ha_sync(self, m_uid):
        PanDeviceId = "42"
        PanDeviceXpath = "path"
        PanDeviceElementStr = "element string"

        spec = {
            "id": PanDeviceId,
        }
        m_panos = mock.Mock(**spec)
        self.obj.nearest_pandevice = mock.Mock(return_value=m_panos)
        self.obj.xpath_short = mock.Mock(return_value=PanDeviceXpath)
        self.obj.element_str = mock.Mock(return_value=PanDeviceElementStr)
        m_uid.return_value = "uid"
        for x in range(3):
            child = mock.Mock(**spec)
            self.obj.children.append(child)

        ret_val = self.obj.create()

        self.assertIsNone(ret_val)
        m_panos.set_config_changed.assert_called_once_with()
        m_panos.active().xapi.set.assert_called_once_with(
            PanDeviceXpath,
            PanDeviceElementStr,
            retry_on_peer=self.obj.HA_SYNC,
        )
        self.obj.xpath_short.assert_called_once_with()
        self.obj.element_str.assert_called_once_with()
        for c in self.obj.children:
            c._check_child_methods.assert_called_once_with("create")

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    def test_create_without_ha_sync(self, m_uid):
        PanDeviceId = "42"
        PanDeviceXpath = "path"
        PanDeviceElementStr = "element string"

        self.obj.HA_SYNC = False

        spec = {
            "id": PanDeviceId,
        }
        m_panos = mock.Mock(**spec)
        self.obj.nearest_pandevice = mock.Mock(return_value=m_panos)
        self.obj.xpath_short = mock.Mock(return_value=PanDeviceXpath)
        self.obj.element_str = mock.Mock(return_value=PanDeviceElementStr)
        m_uid.return_value = "uid"
        for x in range(3):
            child = mock.Mock()
            self.obj.children.append(child)

        ret_val = self.obj.create()

        self.assertIsNone(ret_val)
        m_panos.set_config_changed.assert_called_once_with()
        m_panos.xapi.set.assert_called_once_with(
            PanDeviceXpath,
            PanDeviceElementStr,
            retry_on_peer=self.obj.HA_SYNC,
        )
        self.obj.xpath_short.assert_called_once_with()
        self.obj.element_str.assert_called_once_with()
        for c in self.obj.children:
            c._check_child_methods.assert_called_once_with("create")

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    def test_delete_with_ha_sync_no_parent(self, m_uid):
        PanDeviceId = "42"
        PanDeviceXpath = "path"

        spec = {
            "id": PanDeviceId,
        }
        m_panos = mock.Mock(**spec)
        self.obj.nearest_pandevice = mock.Mock(return_value=m_panos)
        self.obj.xpath = mock.Mock(return_value=PanDeviceXpath)
        m_uid.return_value = "uid"
        for x in range(3):
            child = mock.Mock(**spec)
            self.obj.children.append(child)

        ret_val = self.obj.delete()

        self.assertIsNone(ret_val)
        m_panos.set_config_changed.assert_called_once_with()
        m_panos.active().xapi.delete.assert_called_once_with(
            PanDeviceXpath,
            retry_on_peer=self.obj.HA_SYNC,
        )
        self.obj.xpath.assert_called_once_with()
        for c in self.obj.children:
            c._check_child_methods.assert_called_once_with("delete")

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    def test_delete_with_ha_sync_and_parent(self, m_uid):
        PanDeviceId = "42"
        PanDeviceXpath = "path"
        Uid = "uid"

        spec = {
            "id": PanDeviceId,
        }
        m_panos = mock.Mock(**spec)
        self.obj.parent = mock.Mock()
        self.obj.nearest_pandevice = mock.Mock(return_value=m_panos)
        self.obj.xpath = mock.Mock(return_value=PanDeviceXpath)
        m_uid.return_value = Uid
        for x in range(3):
            child = mock.Mock(**spec)
            self.obj.children.append(child)

        ret_val = self.obj.delete()

        self.assertIsNone(ret_val)
        self.obj.parent.remove.assert_called_once_with(self.obj)
        m_panos.set_config_changed.assert_called_once_with()
        m_panos.active().xapi.delete.assert_called_once_with(
            PanDeviceXpath,
            retry_on_peer=self.obj.HA_SYNC,
        )
        self.obj.xpath.assert_called_once_with()
        for c in self.obj.children:
            c._check_child_methods.assert_called_once_with("delete")

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    def test_delete_without_ha_sync(self, m_uid):
        PanDeviceId = "42"
        PanDeviceXpath = "path"

        m_uid.return_value = "uid"

        self.obj.HA_SYNC = False

        spec = {
            "id": PanDeviceId,
        }
        m_panos = mock.Mock(**spec)
        self.obj.nearest_pandevice = mock.Mock(return_value=m_panos)
        self.obj.xpath = mock.Mock(return_value=PanDeviceXpath)
        for x in range(3):
            child = mock.Mock()

    # Skip update

    # Skip refresh

    # Skip refresh_variable

    # Skip _refresh_children

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    def test__refresh_xml_default_args_none_suffix(self, m_uid):
        Xpath = "/x/path"
        lasttag = ""

        expected = "foo"
        spec = {
            "find.return_value": expected,
        }
        m_root = mock.Mock(**spec)
        m_uid.return_value = "uid"

        spec = {
            "id": "myid",
            "xapi.get.return_value": m_root,
        }
        m_panos = mock.Mock(**spec)

        self.obj.nearest_pandevice = mock.Mock(return_value=m_panos)
        self.obj.xpath = mock.Mock(return_value=Xpath)

        ret_val = self.obj._refresh_xml(False, True)

        self.assertEqual(expected, ret_val)
        m_panos.xapi.get.assert_called_once_with(Xpath, retry_on_peer=self.obj.HA_SYNC)
        self.obj.xpath.assert_called_once_with()
        m_root.find.assert_called_once_with("result/{0}".format(lasttag))

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    def test__refresh_xml_default_args_with_member_suffix(self, m_uid):
        Xpath = "/x/path"
        lasttag = "member"

        expected = "foo"
        spec = {
            "find.return_value": expected,
        }
        m_root = mock.Mock(**spec)
        m_uid.return_value = "uid"

        spec = {
            "id": "myid",
            "xapi.get.return_value": m_root,
        }
        m_panos = mock.Mock(**spec)

        self.obj.nearest_pandevice = mock.Mock(return_value=m_panos)
        self.obj.xpath = mock.Mock(return_value=Xpath)
        self.obj.SUFFIX = Base.MEMBER

        ret_val = self.obj._refresh_xml(False, True)

        self.assertEqual(expected, ret_val)
        m_panos.xapi.get.assert_called_once_with(Xpath, retry_on_peer=self.obj.HA_SYNC)
        self.obj.xpath.assert_called_once_with()
        m_root.find.assert_called_once_with("result/{0}".format(lasttag))

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    def test__refresh_xml_default_args_with_entry_suffix(self, m_uid):
        Xpath = "/x/path"
        lasttag = "entry"

        expected = "foo"
        spec = {
            "find.return_value": expected,
        }
        m_root = mock.Mock(**spec)
        m_uid.return_value = "uid"

        spec = {
            "id": "myid",
            "xapi.get.return_value": m_root,
        }
        m_panos = mock.Mock(**spec)

        self.obj.nearest_pandevice = mock.Mock(return_value=m_panos)
        self.obj.xpath = mock.Mock(return_value=Xpath)
        self.obj.SUFFIX = Base.ENTRY

        ret_val = self.obj._refresh_xml(False, True)

        self.assertEqual(expected, ret_val)
        m_panos.xapi.get.assert_called_once_with(Xpath, retry_on_peer=self.obj.HA_SYNC)
        self.obj.xpath.assert_called_once_with()
        m_root.find.assert_called_once_with("result/{0}".format(lasttag))

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    def test__refresh_xml_with_running_config(self, m_uid):
        Xpath = "/x/path"
        lasttag = ""

        expected = "foo"
        spec = {
            "find.return_value": expected,
        }
        m_root = mock.Mock(**spec)
        m_uid.return_value = "uid"

        spec = {
            "id": "myid",
            "xapi.show.return_value": m_root,
        }
        m_panos = mock.Mock(**spec)

        self.obj.nearest_pandevice = mock.Mock(return_value=m_panos)
        self.obj.xpath = mock.Mock(return_value=Xpath)
        self.obj.refresh = mock.Mock()

        ret_val = self.obj._refresh_xml(True, True)

        self.assertEqual(expected, ret_val)
        m_panos.xapi.show.assert_called_once_with(Xpath, retry_on_peer=self.obj.HA_SYNC)
        self.obj.xpath.assert_called_once_with()
        m_root.find.assert_called_once_with("result/{0}".format(lasttag))

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    def test__refresh_xml_no_refresh_children(self, m_uid):
        Xpath = "/x/path"
        lasttag = ""

        expected = "foo"
        spec = {
            "find.return_value": expected,
        }
        m_root = mock.Mock(**spec)
        m_uid.return_value = "uid"

        spec = {
            "id": "myid",
            "xapi.get.return_value": m_root,
        }
        m_panos = mock.Mock(**spec)

        self.obj.nearest_pandevice = mock.Mock(return_value=m_panos)
        self.obj.xpath = mock.Mock(return_value=Xpath)
        self.obj.refresh = mock.Mock()

        ret_val = self.obj._refresh_xml(False, False)

        self.assertEqual(expected, ret_val)
        m_panos.xapi.get.assert_called_once_with(Xpath, retry_on_peer=self.obj.HA_SYNC)
        self.obj.xpath.assert_called_once_with()
        m_root.find.assert_called_once_with("result/{0}".format(lasttag))

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    def test__refresh_xml_api_action_raises_pannosuchnode_with_exceptions_on_raises_error(
        self, m_uid
    ):
        Xpath = "/x/path"

        spec = {
            "id": "myid",
            "xapi.get.side_effect": Err.PanNoSuchNode,
        }
        m_panos = mock.Mock(**spec)
        self.obj.nearest_pandevice = mock.Mock(return_value=m_panos)
        self.obj.xpath = mock.Mock(return_value=Xpath)
        m_uid.return_value = "uid"

        self.assertRaises(Err.PanObjectMissing, self.obj._refresh_xml, False, True)
        m_panos.xapi.get.assert_called_once_with(Xpath, retry_on_peer=self.obj.HA_SYNC)
        self.obj.xpath.assert_called_once_with()

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    def test__refresh_xml_api_action_raises_pannosuchnode_with_exceptions_off_returns_none(
        self, m_uid
    ):
        Xpath = "/x/path"

        spec = {
            "id": "myid",
            "xapi.get.side_effect": Err.PanNoSuchNode,
        }
        m_panos = mock.Mock(**spec)
        self.obj.nearest_pandevice = mock.Mock(return_value=m_panos)
        self.obj.xpath = mock.Mock(return_value=Xpath)
        m_uid.return_value = "uid"

        ret_val = self.obj._refresh_xml(False, False)

        self.assertIsNone(ret_val)
        m_panos.xapi.get.assert_called_once_with(Xpath, retry_on_peer=self.obj.HA_SYNC)
        self.obj.xpath.assert_called_once_with()

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    def test__refresh_xml_api_action_raises_panxapierror_with_exceptions_on_raises_error(
        self, m_uid
    ):
        Xpath = "/x/path"

        spec = {
            "id": "myid",
            "xapi.get.side_effect": pan.xapi.PanXapiError,
        }
        m_panos = mock.Mock(**spec)
        self.obj.nearest_pandevice = mock.Mock(return_value=m_panos)
        self.obj.xpath = mock.Mock(return_value=Xpath)
        m_uid.return_value = "uid"

        self.assertRaises(Err.PanObjectMissing, self.obj._refresh_xml, False, True)
        m_panos.xapi.get.assert_called_once_with(Xpath, retry_on_peer=self.obj.HA_SYNC)
        self.obj.xpath.assert_called_once_with()

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    def test__refresh_xml_api_action_raises_panxapierror_with_exceptions_off_returns_none(
        self, m_uid
    ):
        Xpath = "/x/path"

        spec = {
            "id": "myid",
            "xapi.get.side_effect": pan.xapi.PanXapiError,
        }
        m_panos = mock.Mock(**spec)
        self.obj.nearest_pandevice = mock.Mock(return_value=m_panos)
        self.obj.xpath = mock.Mock(return_value=Xpath)
        m_uid.return_value = "uid"

        ret_val = self.obj._refresh_xml(False, False)

        self.assertIsNone(ret_val)
        m_panos.xapi.get.assert_called_once_with(Xpath, retry_on_peer=self.obj.HA_SYNC)
        self.obj.xpath.assert_called_once_with()

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    def test__refresh_xml_find_fails_with_exceptions_on_raises_error(self, m_uid):
        Xpath = "/x/path"
        lasttag = ""

        expected = "foo"
        spec = {
            "find.return_value": None,
        }
        m_root = mock.Mock(**spec)
        m_uid.return_value = "uid"

        spec = {
            "id": "myid",
            "xapi.get.return_value": m_root,
        }
        m_panos = mock.Mock(**spec)

        self.obj.nearest_pandevice = mock.Mock(return_value=m_panos)
        self.obj.xpath = mock.Mock(return_value=Xpath)

        self.assertRaises(Err.PanObjectMissing, self.obj._refresh_xml, False, True)
        m_panos.xapi.get.assert_called_once_with(Xpath, retry_on_peer=self.obj.HA_SYNC)
        self.obj.xpath.assert_called_once_with()
        m_root.find.assert_called_once_with("result/{0}".format(lasttag))

    @mock.patch("panos.base.PanObject.uid", new_callable=mock.PropertyMock)
    def test__refresh_xml_find_fails_with_exceptions_off_returns_none(self, m_uid):
        """Requires exceptions=False."""
        Xpath = "/x/path"
        lasttag = ""

        expected = "foo"
        spec = {
            "find.return_value": None,
        }
        m_root = mock.Mock(**spec)
        m_uid.return_value = "uid"

        spec = {
            "id": "myid",
            "xapi.get.return_value": m_root,
        }
        m_panos = mock.Mock(**spec)

        self.obj.nearest_pandevice = mock.Mock(return_value=m_panos)
        self.obj.xpath = mock.Mock(return_value=Xpath)

        ret_val = self.obj._refresh_xml(False, False)

        self.assertIsNone(ret_val)
        m_panos.xapi.get.assert_called_once_with(Xpath, retry_on_peer=self.obj.HA_SYNC)
        self.obj.xpath.assert_called_once_with()
        m_root.find.assert_called_once_with("result/{0}".format(lasttag))

    def test_nearest_pandevice(self):
        expected = "return value"

        self.obj._nearest_pandevice = mock.Mock(return_value=expected)

        ret_val = self.obj.nearest_pandevice()

        self.assertEqual(expected, ret_val)
        self.obj._nearest_pandevice.assert_called_once_with()

    def test__nearest_pandevice_with_parent(self):
        expected = "ParentObject"

        spec = {
            "_nearest_pandevice.return_value": expected,
        }
        self.obj.parent = mock.Mock(**spec)

        ret_val = self.obj._nearest_pandevice()

        self.assertEqual(expected, ret_val)
        self.obj.parent._nearest_pandevice.assert_called_once_with()

    def test__nearest_pandevice_without_parent_raises_error(self):
        self.assertRaises(Err.PanDeviceNotSet, self.obj._nearest_pandevice)

    def test_panorama_with_parent(self):
        expected = "PanoramaObject"

        spec = {
            "panorama.return_value": expected,
        }
        self.obj.parent = mock.Mock(**spec)

        ret_val = self.obj.panorama()

        self.assertEqual(expected, ret_val)
        self.obj.parent.panorama.assert_called_once_with()

    def test_panorama_without_parent_raises_error(self):
        self.assertRaises(Err.PanDeviceNotSet, self.obj.panorama)

    def test_devicegroup_with_parent(self):
        expected = "DeviceGroup"

        spec = {
            "devicegroup.return_value": expected,
        }
        self.obj.parent = mock.Mock(**spec)

        ret_val = self.obj.devicegroup()

        self.assertEqual(expected, ret_val)
        self.obj.parent.devicegroup.assert_called_once_with()

    def test_devicegroup_without_parent(self):
        ret_val = self.obj.devicegroup()

        self.assertIsNone(ret_val)

    # Skip find

    # Skip findall

    # Skip find_or_create

    # Skip findall_or_create

    # Skip find_index

    # Skip applyall

    # Skip refreshall

    # Skip refreshall_from_xml

    # Skip _parse_xml


class TestParamPath(unittest.TestCase):
    def setUp(self):
        self.elm = ET.Element("myroot")

    def test_element_for_exclude_returns_none(self):
        settings = {"baz": "jack"}
        p = Base.ParamPath(
            "baz",
            path="foo/bar",
            vartype=None,
            condition=None,
            values=None,
            exclude=True,
        )

        result = p.element(self.elm, settings, False)

        self.assertIsNone(result)

    def test_element_path_has_variable(self):
        p = Base.ParamPath(
            "baz", path="{mode}/bar/baz", vartype=None, condition=None, values=None
        )
        settings = {"baz": "jack", "mode": "layer3"}

        result = p.element(self.elm, settings, False)
        self.assertIsNotNone(result)

        elm = result.find("./layer3/bar/baz")
        self.assertIsNotNone(elm, msg="Failed: elm = {0}".format(ET.tostring(result)))
        self.assertEqual(settings["baz"], elm.text)

    def test_element_for_vartype_member_for_string(self):
        p = Base.ParamPath(
            "baz", path="foo/bar/baz", vartype="member", condition=None, values=None
        )
        settings = {"baz": "jack"}

        result = p.element(self.elm, settings, False)
        self.assertIsNotNone(result)

        elm = result.findall("./foo/bar/baz/member")
        self.assertTrue(elm)
        self.assertEqual(1, len(elm))
        self.assertEqual(settings["baz"], elm[0].text)

    def test_element_for_vartype_member_for_list(self):
        p = Base.ParamPath(
            "baz", path="foo/bar/baz", vartype="member", condition=None, values=None
        )
        settings = {"baz": ["jack", "john", "jane", "margret"]}

        result = p.element(self.elm, settings, False)
        self.assertIsNotNone(result)

        elms = result.findall("./foo/bar/baz/member")
        self.assertEqual(len(settings["baz"]), len(elms))

        for elm in elms:
            self.assertTrue(elm.text in settings["baz"])


class Abouter(object):
    def __init__(self, mode="layer3"):
        self.mode = mode

    def _about_object(self):
        return {"mode": self.mode}


class ParentClass1(Abouter):
    pass


class ParentClass2(Abouter):
    pass


class UnassociatedParent(Abouter):
    pass


class TestParentAwareXpathBasics(unittest.TestCase):
    DEFAULT_PATH_1 = "/default/path/1"
    DEFAULT_PATH_2 = "/default/path/2"
    SPECIFIED_PATH_1 = "/some/specific/path/1"
    SPECIFIED_PATH_2 = "/some/specific/path/2"

    def setUp(self):
        self.obj = Base.ParentAwareXpath()
        self.obj.add_profile(value=self.DEFAULT_PATH_1)
        self.obj.add_profile("1.0.0", self.DEFAULT_PATH_2)
        self.obj.add_profile(
            value=self.SPECIFIED_PATH_1, parents=("ParentClass1", "ParentClass2")
        )
        self.obj.add_profile(
            "2.0.0", self.SPECIFIED_PATH_2, ("ParentClass1", "ParentClass2")
        )

    def test_old_default_xpath(self):
        parent = UnassociatedParent()

        self.assertEqual(
            self.DEFAULT_PATH_1, self.obj._get_versioned_value((0, 5, 0), parent)
        )

    def test_new_default_xpath(self):
        parent = UnassociatedParent()

        self.assertEqual(
            self.DEFAULT_PATH_2, self.obj._get_versioned_value((1, 0, 0), parent)
        )

    def test_old_specefied_xpath_for_class1(self):
        parent = ParentClass1()

        self.assertEqual(
            self.SPECIFIED_PATH_1, self.obj._get_versioned_value((0, 5, 0), parent)
        )

    def test_new_specefied_xpath_for_class1(self):
        parent = ParentClass1()

        self.assertEqual(
            self.SPECIFIED_PATH_2, self.obj._get_versioned_value((2, 0, 0), parent)
        )

    def test_old_specefied_xpath_for_class2(self):
        parent = ParentClass2()

        self.assertEqual(
            self.SPECIFIED_PATH_1, self.obj._get_versioned_value((0, 0, 0), parent)
        )

    def test_new_specefied_xpath_for_class2(self):
        parent = ParentClass2()

        self.assertEqual(
            self.SPECIFIED_PATH_2, self.obj._get_versioned_value((5, 0, 0), parent)
        )

    def test_no_parent_gets_newest_version(self):
        parent = None

        self.assertEqual(
            self.DEFAULT_PATH_2,
            self.obj._get_versioned_value(
                Base.VersionedPanObject._UNKNOWN_PANOS_VERSION, parent
            ),
        )

    def test_no_fallback_raises_value_error(self):
        parent = None
        obj = Base.ParentAwareXpath()
        obj.add_profile(
            parents=("ParentClass1",),
            value="/some/path",
        )

        self.assertRaises(ValueError, obj._get_versioned_value, (1, 0, 0), parent)


class TestParentAwareXpathWithParams(unittest.TestCase):
    OLD_LAYER3_PATH = "/units/layer3/old"
    NEW_LAYER3_PATH = "/units/layer3/new"
    OLD_LAYER2_PATH = "/units/layer2/old"
    NEW_LAYER2_PATH = "/units/layer2/new"

    def setUp(self):
        self.obj = Base.ParentAwareXpath()
        self.obj.add_profile(parents=("ParentClass1", None), value=self.OLD_LAYER3_PATH)
        self.obj.add_profile(
            version="1.0.0", parents=("ParentClass1", None), value=self.NEW_LAYER3_PATH
        )
        self.obj.add_profile(
            parents=("ParentClass1",),
            parent_param="mode",
            parent_param_values=["junk", "layer2"],
            value=self.OLD_LAYER2_PATH,
        )
        self.obj.add_profile(
            version="2.0.0",
            parents=("ParentClass1",),
            parent_param="mode",
            parent_param_values=["junk", "layer2"],
            value=self.NEW_LAYER2_PATH,
        )

    def test_old_default_path(self):
        parent = UnassociatedParent("foo")

        self.assertEqual(
            self.OLD_LAYER3_PATH, self.obj._get_versioned_value((0, 5, 0), parent)
        )

    def test_known_parent_and_param_for_old_l3_path(self):
        parent = ParentClass1()

        self.assertEqual(
            self.OLD_LAYER3_PATH, self.obj._get_versioned_value((0, 5, 0), parent)
        )

    def test_known_parent_and_param_for_new_l3_path(self):
        parent = ParentClass1()

        self.assertEqual(
            self.NEW_LAYER3_PATH, self.obj._get_versioned_value((1, 5, 0), parent)
        )

    def test_known_parent_and_param_for_old_l2_path(self):
        parent = ParentClass1("layer2")

        self.assertEqual(
            self.OLD_LAYER2_PATH, self.obj._get_versioned_value((0, 1, 0), parent)
        )

    def test_known_parent_and_param_for_new_l2_path(self):
        parent = ParentClass1("layer2")

        self.assertEqual(
            self.NEW_LAYER2_PATH, self.obj._get_versioned_value((5, 1, 0), parent)
        )

    def test_no_parent_gets_newest_default(self):
        parent = None

        self.assertEqual(
            self.NEW_LAYER3_PATH,
            self.obj._get_versioned_value(
                Base.VersionedPanObject._UNKNOWN_PANOS_VERSION, parent
            ),
        )


class MyVersionedObject(Base.VersionedPanObject):
    SUFFIX = Base.ENTRY

    def _setup(self):
        params = []

        params.append(
            Base.VersionedParamPath("entries", path="multiple/entries", vartype="entry")
        )
        params.append(
            Base.VersionedParamPath(
                "members", path="multiple/members", vartype="member"
            )
        )
        params.append(Base.VersionedParamPath("someint", path="someint", vartype="int"))
        params.append(
            Base.VersionedParamPath("base_uuid", path="uuid", vartype="attrib")
        )
        params.append(Base.VersionedParamPath("action", path="config/action"))
        params.append(
            Base.VersionedParamPath(
                "action_uuid", path="config/action/uuid", vartype="attrib"
            )
        )

        self._params = tuple(params)


class TestVariableRefreshes(unittest.TestCase):
    def obj(self, key, attribs, value):
        o = MyVersionedObject("foo")
        o.xpath = mock.Mock(return_value="/unit/test/xpath/for/entry[@name='foo']")

        av = ""
        if attribs:
            for k, v in attribs.items():
                av += ' {0}="{1}"'.format(k, v)
        respString = "<response><result><{0}{1}>{2}</{0}></result></response>".format(
            key, av, value, key
        )
        resp = ET.fromstring(respString)

        spec = {
            "id": "unittest",
            "get_device_version.return_value": o._UNKNOWN_PANOS_VERSION,
            "xapi.show.return_value": resp,
            "xapi.get.return_value": resp,
        }
        m = mock.Mock(**spec)

        o.nearest_pandevice = mock.Mock(return_value=m)

        return m, o

    def test_entry_refresh(self):
        m, o = self.obj("entries", None, "<entry name='one'/><entry name='two'/>")

        ans = o.refresh_variable("entries")

        m.xapi.get.assert_called_once_with(
            o.xpath() + "/multiple/entries",
            retry_on_peer=o.HA_SYNC,
        )
        self.assertEqual(ans, o.entries)
        self.assertEqual(ans, ["one", "two"])

    def test_member_refresh(self):
        m, o = self.obj(
            "members", None, "<member>first</member><member>second</member>"
        )

        ans = o.refresh_variable("members")

        m.xapi.get.assert_called_once_with(
            o.xpath() + "/multiple/members",
            retry_on_peer=o.HA_SYNC,
        )
        self.assertEqual(ans, o.members)
        self.assertEqual(ans, ["first", "second"])

    def test_int_refresh(self):
        m, o = self.obj("someint", None, "42")

        ans = o.refresh_variable("someint")

        m.xapi.get.assert_called_once_with(
            o.xpath() + "/someint",
            retry_on_peer=o.HA_SYNC,
        )
        self.assertEqual(ans, o.someint)
        self.assertEqual(ans, 42)

    def test_base_attrib_refresh(self):
        m, o = self.obj("entry", {"name": "foo", "uuid": "1234-56-789"}, "")

        ans = o.refresh_variable("base_uuid")

        m.xapi.get.assert_called_once_with(o.xpath(), retry_on_peer=o.HA_SYNC)
        self.assertEqual(ans, o.base_uuid)
        self.assertEqual(ans, "1234-56-789")

    def test_string_refresh(self):
        m, o = self.obj("action", {"uuid": "1234-56-789"}, "DENY")

        ans = o.refresh_variable("action")

        m.xapi.get.assert_called_once_with(
            o.xpath() + "/config/action",
            retry_on_peer=o.HA_SYNC,
        )
        self.assertEqual(ans, o.action)
        self.assertEqual(ans, "DENY")

    def test_nested_attrib_refresh(self):
        m, o = self.obj("action", {"uuid": "1234-56-789"}, "DENY")

        ans = o.refresh_variable("action_uuid")

        m.xapi.get.assert_called_once_with(
            o.xpath() + "/config/action",
            retry_on_peer=o.HA_SYNC,
        )
        self.assertEqual(ans, o.action_uuid)
        self.assertEqual(ans, "1234-56-789")


class TestEqual(unittest.TestCase):
    def test_ordered(self):
        o1 = MyVersionedObject("a", ["a", "b"], ["c", "d"], 5)
        o2 = MyVersionedObject("a", ["a", "b"], ["c", "d"], 5)

        self.assertTrue(o1.equal(o2))

    def test_unordered_entries(self):
        o1 = MyVersionedObject("a", ["a", "b"], ["c", "d"], 5)
        o2 = MyVersionedObject("a", ["b", "a"], ["c", "d"], 5)

        self.assertTrue(o1.equal(o2))

    def test_unordered_members(self):
        o1 = MyVersionedObject("a", ["a", "b"], ["c", "d"], 5)
        o2 = MyVersionedObject("a", ["a", "b"], ["d", "c"], 5)

        self.assertTrue(o1.equal(o2))

    def test_values_are_unchanged_after_comparison(self):
        o1 = MyVersionedObject("a", ["a", "b"], ["c", "d"], 5)
        o2 = MyVersionedObject("a", ["b", "a"], ["d", "c"], 5)

        o1.equal(o2)

        self.assertEqual(o1.entries, ["a", "b"])
        self.assertEqual(o1.members, ["c", "d"])
        self.assertEqual(o2.entries, ["b", "a"])
        self.assertEqual(o2.members, ["d", "c"])

    def test_str_list_field_is_equal(self):
        o1 = MyVersionedObject(
            "a",
            [
                "a",
            ],
            ["c", "d"],
            5,
        )
        o2 = MyVersionedObject("a", "a", ["c", "d"], 5)

        self.assertTrue(o1.equal(o2))

    def test_unequal_entries_returns_false(self):
        o1 = MyVersionedObject("a", ["a", "b"], ["c", "d"], 5)
        o2 = MyVersionedObject("a", ["a", "i"], ["c", "d"], 5)

        self.assertFalse(o1.equal(o2))

    def test_unequal_members_returns_false(self):
        o1 = MyVersionedObject("a", ["a", "b"], ["c", "d"], 5)
        o2 = MyVersionedObject("a", ["a", "b"], ["c", "i"], 5)

        self.assertFalse(o1.equal(o2))

    def test_unequal_ints_returns_false(self):
        o1 = MyVersionedObject("a", ["a", "b"], ["c", "d"], 5)
        o2 = MyVersionedObject("a", ["a", "b"], ["c", "d"], 6)

        self.assertFalse(o1.equal(o2))


class TestTree(unittest.TestCase):
    def test_dot(self):
        import panos.device as Device

        expected = (
            "digraph configtree {graph [rankdir=LR, fontsize=10, margin=0.001];"
            "node [shape=box, fontsize=10, height=0.001, margin=0.1, ordering=out];"
            '"PanDevice : None" [style=filled fillcolor= '
            'URL="http://pan-os-python.readthedocs.io/en/latest/module-base.html#panos.base.PanDevice" '
            'target="_blank"];"SystemSettings : " [style=filled fillcolor=lightpink '
            'URL="http://pan-os-python.readthedocs.io/en/latest/module-device.html'
            '#panos.device.SystemSettings" target="_blank"];'
            '"PanDevice : None" -> "SystemSettings : ";}'
        )

        fw = Base.PanDevice(hostname=None, serial="Serial")
        sys = Device.SystemSettings()
        fw.add(sys)

        ret_val = fw.dot()
        self.assertEqual(ret_val, expected)


class TestPanDevice(unittest.TestCase):
    def setUp(self):
        self.obj = Base.PanDevice("localhost", "admin", "admin", "secret")
        self.obj._version_info = (99, 0, 0)

    def test_generate_xapi_ssl_context(self):
        context = ssl.create_default_context()
        for device_class in (
            Base.PanDevice,
            panos.firewall.Firewall,
            panos.panorama.Panorama,
        ):
            for kwargs in ({}, {"ssl_context": None}, {"ssl_context": context}):
                with self.subTest(device_class=device_class, kwargs=kwargs):
                    device = device_class("localhost", api_key="secret", **kwargs)

                    self.assertIs(device.xapi.ssl_context, kwargs.get("ssl_context"))

    def test_api_request_ssl_context(self):
        context = ssl.create_default_context()
        device = Base.PanDevice("localhost", api_key="secret", ssl_context=context)
        with mock.patch(
            "pan.xapi.urlopen",
            side_effect=pan.xapi.URLError("certificate verify failed"),
        ) as urlopen:
            self.assertRaises(Err.PanURLError, device.op, "show system info")

        self.assertEqual(urlopen.call_count, 1)
        self.assertIs(urlopen.call_args[1]["context"], context)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)

    def test_api_request_default_ssl_context(self):
        with mock.patch(
            "pan.xapi.urlopen", side_effect=pan.xapi.URLError("connection failed")
        ) as urlopen:
            self.assertRaises(Err.PanURLError, self.obj.op, "show system info")

        context = urlopen.call_args[1]["context"]
        self.assertEqual(context.verify_mode, ssl.CERT_NONE)
        self.assertFalse(context.check_hostname)

    def test_retrieve_api_key_ssl_context(self):
        context = ssl.create_default_context()
        for device_class in (
            Base.PanDevice,
            panos.firewall.Firewall,
            panos.panorama.Panorama,
        ):
            with self.subTest(device_class=device_class):
                device = device_class(
                    "localhost", "admin", "password", ssl_context=context
                )
                with mock.patch(
                    "pan.xapi.urlopen",
                    side_effect=pan.xapi.URLError("certificate verify failed"),
                ) as urlopen:
                    self.assertRaises(Err.PanURLError, device.generate_xapi)

                self.assertEqual(urlopen.call_count, 1)
                self.assertIs(urlopen.call_args[1]["context"], context)
                self.assertIsNone(device._api_key)

    def test_create_from_device_ssl_context(self):
        for context in (None, ssl.create_default_context()):
            for model, device_class in (
                ("PA-VM", panos.firewall.Firewall),
                ("Panorama", panos.panorama.Panorama),
                ("M-100", panos.panorama.Panorama),
            ):
                with self.subTest(context=context, model=model):
                    with mock.patch.object(
                        Base.PanDevice,
                        "refresh_system_info",
                        autospec=True,
                        return_value=("10.0.0", model, "serial"),
                    ) as refresh:
                        device = Base.PanDevice.create_from_device(
                            "localhost", api_key="secret", ssl_context=context
                        )

                    discovery_device = refresh.call_args[0][0]
                    self.assertIs(discovery_device.xapi.ssl_context, context)
                    self.assertIsInstance(device, device_class)
                    self.assertIs(device.xapi.ssl_context, context)

    def test_update_connection_ssl_context(self):
        old_xapi = self.obj.xapi
        context = ssl.create_default_context()
        self.obj.ssl_context = context

        xapi = self.obj.update_connection_method()

        self.assertIsNot(xapi, old_xapi)
        self.assertIs(self.obj.xapi, xapi)
        self.assertIs(xapi.ssl_context, context)

    def test_plugins_empty_release_note(self):
        resp = [
            '<response status="success"><result><plugins>',
            "<entry>",
            "<name>vm_series</name>",
            "<version>1.0.11</version>",
            "<release-date>Built-in</release-date>",
            "<release-note-url><![CDATA[]]></release-note-url>",
            "<pkg-file>vm_series-1.0.11</pkg-file>",
            "<size>15M</size>",
            "<platform>any</platform>",
            "<installed>yes</installed>",
            "<downloaded>yes</downloaded>",
            "</entry>",
            "</plugins></result></response>",
        ]

        spec = {
            "return_value": ET.fromstring("".join(resp)),
        }
        self.obj.op = mock.Mock(**spec)

        ans = self.obj.plugins()
        self.assertTrue(ans is not None)
        self.assertTrue(isinstance(ans, list))
        self.assertTrue(len(ans) == 1)

        ad = ans[0]
        self.assertTrue(isinstance(ad, dict))
        self.assertEqual(ad.get("name"), "vm_series")
        self.assertEqual(ad.get("version"), "1.0.11")
        self.assertEqual(ad.get("release_date"), "Built-in")
        self.assertEqual(ad.get("release_note_url"), "")
        self.assertEqual(ad.get("package_file"), "vm_series-1.0.11")
        self.assertEqual(ad.get("size"), "15M")
        self.assertEqual(ad.get("platform"), "any")
        self.assertEqual(ad.get("installed"), "yes")
        self.assertEqual(ad.get("downloaded"), "yes")


class TestWhoami(unittest.TestCase):
    def test_self_is_present(self):
        expected = "user2"
        resp = [
            "<response>",
            "<result>",
            "<admins>",
            "<entry><admin>user1</admin><type>Web</type></entry>",
            "<entry><admin>{0}</admin><type>Web</type><self/></entry>".format(expected),
            "</admins>",
            "</result>",
            "</response>",
        ]

        spec = {
            "return_value": ET.fromstring("".join(resp)),
        }

        con = Base.PanDevice("127.0.0.1", "a", "b", "c")
        con.op = mock.Mock(**spec)

        self.assertEqual(expected, con.whoami())

    def test_not_present(self):
        resp = [
            "<response>",
            "<result>",
            "<admins>",
            "<entry><admin>user1</admin><type>Web</type></entry>",
            "<entry><admin>user2</admin><type>Web</type></entry>",
            "<entry><admin>user3</admin><type>Web</type></entry>",
            "</admins>",
            "</result>",
            "</response>",
        ]

        spec = {
            "return_value": ET.fromstring("".join(resp)),
        }

        con = Base.PanDevice("127.0.0.1", "a", "b", "c")
        con.op = mock.Mock(**spec)

        self.assertIsNone(con.whoami())


class TestDeleteSimilar(unittest.TestCase):
    def config(self, length=10, count=1, suffix="entry"):
        dev = mock.Mock()
        chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

        listing = []
        for x in range(count):
            obj = Base.PanObject(
                "".join(random.choice(chars) for y in range(length)),
            )
            obj.parent = mock.Mock()
            listing.append(obj)

        # Now tweak the first element for the tests, the rest don't matter.
        obj = listing[0]

        obj._gather_bulk_info = mock.Mock(
            return_value=(dev, listing, None),
        )
        if suffix == "member":
            obj.SUFFIX = Base.MEMBER
        else:
            obj.SUFFIX = Base.ENTRY
        obj._perform_vsys_dict_import_delete = mock.Mock()
        obj.xpath_nosuffix = mock.Mock(return_value="/mock/xpath")

        return dev, listing, obj

    def test_delete_one_entry(self):
        dev, listing, obj = self.config()

        obj.delete_similar()

        dev.xapi.delete.assert_called_once()
        dev.xapi.delete.assert_called_once_with(
            "/mock/xpath/entry[@name='{0}']".format(obj.uid),
            retry_on_peer=obj.HA_SYNC,
        )

    def test_delete_one_member(self):
        dev, listing, obj = self.config(suffix="member")

        obj.delete_similar()

        dev.xapi.delete.assert_called_once()
        dev.xapi.delete.assert_called_once_with(
            "/mock/xpath/member[text()='{0}']".format(obj.uid),
            retry_on_peer=obj.HA_SYNC,
        )

    def test_delete_two_entries(self):
        dev, listing, obj = self.config(count=2)

        obj.delete_similar()

        dev.xapi.delete.assert_called_once()
        dev.xapi.delete.assert_called_once_with(
            "/mock/xpath/entry[@name='{0}' or @name='{1}']".format(
                listing[0].uid, listing[1].uid
            ),
            retry_on_peer=obj.HA_SYNC,
        )

    def test_delete_two_members(self):
        dev, listing, obj = self.config(count=2, suffix="member")

        obj.delete_similar()

        dev.xapi.delete.assert_called_once()
        dev.xapi.delete.assert_called_once_with(
            "/mock/xpath/member[text()='{0}' or text()='{1}']".format(
                listing[0].uid, listing[1].uid
            ),
            retry_on_peer=obj.HA_SYNC,
        )

    def test_delete_gets_chunked_for_entries(self):
        dev, listing, obj = self.config(length=30, count=1000, suffix="entry")

        obj.delete_similar()

        self.assertEqual(2, dev.xapi.delete.call_count)

    def test_delete_gets_chunked_for_members(self):
        dev, listing, obj = self.config(length=30, count=1000, suffix="member")

        obj.delete_similar()

        self.assertEqual(2, dev.xapi.delete.call_count)

    def test_delete_extreme_entries(self):
        dev, listing, obj = self.config(length=30, count=10000, suffix="entry")

        obj.delete_similar()

        self.assertTrue(dev.xapi.delete.call_count > 2)

    def test_delete_extreme_members(self):
        dev, listing, obj = self.config(length=30, count=10000, suffix="member")

        obj.delete_similar()

        self.assertTrue(dev.xapi.delete.call_count > 2)


class TestIsReady(unittest.TestCase):
    @mock.patch("time.sleep")
    def test_ok(self, mocksleep):
        fw = Base.PanDevice("127.0.0.1", "admin", "secret", api_key="apikey")
        fw.xapi.op = mock.Mock(
            side_effect=[
                Err.PanURLError,
                pan.xapi.PanXapiError,
                Err.PanXapiError,
                ET.fromstring("<response><result>yes</result></response>"),
                ValueError,
            ],
        )

        ans = fw.is_ready()

        assert ans == True
        assert mocksleep.call_count == 3

    @mock.patch("time.sleep")
    def test_times_out(self, mocksleep):
        fw = Base.PanDevice("127.0.0.1", "admin", "secret", api_key="apikey")
        fw.xapi.op = mock.Mock(
            side_effect=[
                Err.PanURLError,
                ValueError,
            ],
        )

        ans = fw.is_ready(seconds=0)

        assert ans == False
        assert mocksleep.call_count == 0


class TestVsysOperationsCreateImport(unittest.TestCase):
    def test_create_import_escapes_uid(self):
        evil_name = "zone&<bad>"
        fw = panos.firewall.Firewall(
            "fw1", "user", "passwd", "authkey", serial="S", vsys="vsys1"
        )
        vlan = panos.network.Vlan(evil_name)
        fw.add(vlan)

        with mock.patch.object(
            panos.network.Vlan,
            "XPATH_IMPORT",
            new_callable=mock.PropertyMock,
            return_value="/network/vlan",
        ):
            fw.xapi.set = mock.Mock()
            vlan.create_import("vsys1")

        args, _ = fw.xapi.set.call_args
        element = args[1]
        self.assertEqual(element, "<member>zone&amp;&lt;bad&gt;</member>")
        parsed = ET.fromstring(element)
        self.assertEqual(parsed.text, evil_name)


if __name__ == "__main__":
    unittest.main()
