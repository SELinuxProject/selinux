import os
import unittest
import xml.etree.ElementTree as ET

POLICY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "org.selinux.policy")


class PolkitPolicyTests(unittest.TestCase):

    def setUp(self):
        # the <message> of an action is the text of polkit's authentication dialog
        self.messages = {action.get("id").rsplit(".", 1)[1]: action.findtext("message")
                         for action in ET.parse(POLICY).getroot().findall("action")}

    def test_change_default_mode_message(self):
        "Verify that the message of change_default_mode names that action"
        self.assertIn("change_default_mode", self.messages["change_default_mode"].split())

    def test_message_does_not_name_other_action(self):
        "Verify that the message of an action names no other action"
        for name, message in self.messages.items():
            for other in self.messages:
                if other != name:
                    self.assertNotIn(other, message.split(), "in the message of %s" % name)

    def test_messages_are_unique(self):
        "Verify that each action has a message of its own"
        messages = list(self.messages.values())
        self.assertEqual(sorted(set(messages)), sorted(messages))


if __name__ == "__main__":
    unittest.main()
