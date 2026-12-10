#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 grommunio GmbH
"""Record the answers of an EWS server to fixed requests, or compare them.

The password of the user is read from standard input. It never appears on
the command line.

  printf '%s\\n' "$PASSWORD" | python3 tests/ews_golden.py \\
      --url https://mail.example.test --user a@example.test \\
      --other b@example.test --capture DIR

  printf '%s\\n' "$PASSWORD" | python3 tests/ews_golden.py \\
      --url https://mail.example.test --user a@example.test \\
      --other b@example.test --compare DIR

The run creates a folder "ews-golden" with a few items in the mailbox of
the user, sends one message to the user, changes the out of office
settings and one inbox rule, and removes all of it at the end, except for
the delivered message. Out of office is left disabled. Use a mailbox made
for tests. Ids, change keys, times and other values that differ from run
to run are masked in the stored answers. Times of the year 2031 are the
ones the requests set, they are kept.
"""

import argparse
import base64
import difflib
import http.client
import os
import re
import ssl
import sys
import urllib.parse
import xml.dom.minidom

FOLDER = "ews-golden"
T = "http://schemas.microsoft.com/exchange/services/2006/types"
M = "http://schemas.microsoft.com/exchange/services/2006/messages"

ENVELOPE = """<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"
 xmlns:t="%s" xmlns:m="%s">
<soap:Header><t:RequestServerVersion Version="Exchange2013_SP1"/></soap:Header>
<soap:Body>%%s</soap:Body>
</soap:Envelope>""" % (T, M)

# Values that differ between two runs against the same mailbox
MASKS = (
    (re.compile(r'\b(Id|ChangeKey|RootItemId|RootItemChangeKey)="[^"]*"'),
     r'\1="MASKED"'),
    (re.compile(r'\b(MajorVersion|MinorVersion|MajorBuildNumber|'
                r'MinorBuildNumber)="[^"]*"'), r'\1="MASKED"'),
    (re.compile(
        r"(?<!\d)(?!2031)\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)?"
    ), "TIME"),
    (re.compile(r"(<(\w+:)?(SyncState|RuleId|InternetMessageId|"
                r"ConversationIndex|UID|Size|MimeContent|InstanceKey|"
                r"DateTimeStamp)\b[^>]*>)[^<]*"), r"\1MASKED"),
)


class Server:

	def __init__(self, url, user, password, insecure):
		parts = urllib.parse.urlsplit(url)
		if parts.scheme != "https" or not parts.hostname:
			raise ValueError("the URL must be https://host[:port]")
		self.host = parts.hostname
		self.port = parts.port or 443
		self.path = parts.path.rstrip("/") + "/EWS/Exchange.asmx"
		cred = ("%s:%s" % (user, password)).encode("utf-8")
		self.auth = "Basic " + base64.b64encode(cred).decode("ascii")
		self.context = ssl.create_default_context()
		if insecure:
			self.context.check_hostname = False
			self.context.verify_mode = ssl.CERT_NONE

	def call(self, body):
		"""Send one request, return the status and the answer text."""
		conn = http.client.HTTPSConnection(self.host,
		                                   self.port,
		                                   timeout=120,
		                                   context=self.context)
		try:
			conn.request(
			    "POST", self.path, (ENVELOPE % body).encode("utf-8"), {
			        "Content-Type": "text/xml; charset=utf-8",
			        "Authorization": self.auth
			    })
			rsp = conn.getresponse()
			return rsp.status, rsp.read().decode("utf-8", "replace")
		finally:
			conn.close()


def mask(status, text):
	"""The stored form of an answer: one element per line, masked."""
	try:
		text = xml.dom.minidom.parseString(text).toprettyxml(indent=" ")
	except Exception:
		pass
	for pattern, repl in MASKS:
		text = pattern.sub(repl, text)
	lines = [line.rstrip() for line in text.splitlines() if line.strip()]
	return "HTTP %d\n%s\n" % (status, "\n".join(lines))


def first_id(text, element):
	"""Id and ChangeKey attributes of the first element of that name."""
	m = re.search(r"<(?:\w+:)?%s\b([^>]*)>" % element, text)
	if m is None:
		return None
	ident = re.search(r'\bId="([^"]*)"', m.group(1))
	key = re.search(r'\bChangeKey="([^"]*)"', m.group(1))
	if ident is None:
		return None
	return ident.group(1), key.group(1) if key is not None else None


def ref(tag, ident):
	"""An id element. The placeholder of a failed step gives an error."""
	if ident is None:
		return '<t:%s Id="AAAA"/>' % tag
	if ident[1] is None:
		return '<t:%s Id="%s"/>' % (tag, ident[0])
	return '<t:%s Id="%s" ChangeKey="%s"/>' % (tag, ident[0], ident[1])


def attrs(ident):
	"""The id as attributes of an element of the messages namespace."""
	return ref("x", ident)[len("<t:x "):-len("/>")]


def mailbox(addr):
	return "<t:Mailbox><t:EmailAddress>%s</t:EmailAddress></t:Mailbox>" % addr


def set_field(uri, kind, inner):
	return ('<t:SetItemField><t:FieldURI FieldURI="%s"/><t:%s>%s</t:%s>'
	        "</t:SetItemField>" % (uri, kind, inner, kind))


def update(ident, updates, extra=""):
	return ('<m:UpdateItem ConflictResolution="AlwaysOverwrite" '
	        'MessageDisposition="SaveOnly"%s><m:ItemChanges><t:ItemChange>'
	        "%s<t:Updates>%s</t:Updates></t:ItemChange></m:ItemChanges>"
	        "</m:UpdateItem>" % (extra, ref("ItemId", ident), updates))


def get_item(ident, shape="AllProperties", extra=""):
	return ("<m:GetItem><m:ItemShape><t:BaseShape>%s</t:BaseShape>%s"
	        "</m:ItemShape><m:ItemIds>%s</m:ItemIds></m:GetItem>" %
	        (shape, extra, ref("ItemId", ident)))


def oof(addr, state):
	return ("<m:SetUserOofSettingsRequest><t:Mailbox><t:Address>%s</t:Address>"
	        "</t:Mailbox><t:UserOofSettings><t:OofState>%s</t:OofState>"
	        "<t:ExternalAudience>None</t:ExternalAudience>"
	        "<t:InternalReply><t:Message>golden internal</t:Message>"
	        "</t:InternalReply><t:ExternalReply><t:Message>golden external"
	        "</t:Message></t:ExternalReply></t:UserOofSettings>"
	        "</m:SetUserOofSettingsRequest>" % (addr, state))


def fields(*uris):
	return ("<t:AdditionalProperties>%s</t:AdditionalProperties>" %
	        "".join('<t:FieldURI FieldURI="%s"/>' % u for u in uris))


# AllProperties of the server leaves these out. Without them the answers do
# not show what the UpdateItem requests wrote.
MSG_FIELDS = fields("item:Body", "item:Categories", "item:Importance",
                    "item:Flag", "message:ToRecipients",
                    "message:CcRecipients")
EVENT_FIELDS = fields("item:Body", "item:Categories")

ATTENDEES = ("<t:Attendee>%s</t:Attendee>" * 2)
WEEKLY = ("<t:WeeklyRecurrence><t:Interval>1</t:Interval>"
          "<t:DaysOfWeek>Monday Wednesday</t:DaysOfWeek></t:WeeklyRecurrence>"
          "<t:NumberedRecurrence><t:StartDate>2031-03-03</t:StartDate>"
          "<t:NumberOfOccurrences>4</t:NumberOfOccurrences>"
          "</t:NumberedRecurrence>")
DAILY = ("<t:DailyRecurrence><t:Interval>2</t:Interval></t:DailyRecurrence>"
         "<t:EndDateRecurrence><t:StartDate>2031-03-03</t:StartDate>"
         "<t:EndDate>2031-03-21</t:EndDate></t:EndDateRecurrence>")


def steps(user, other):
	"""
    Yield (name, function). The function gets the dict of the ids found so
    far and returns the request body. After each answer, the ids named in
    the third member are stored: (key, element name).
    """
	dist = lambda name: '<t:DistinguishedFolderId Id="%s"/>' % name
	yield ("getfolder_inbox", lambda s:
	       "<m:GetFolder><m:FolderShape><t:BaseShape>IdOnly</t:BaseShape>"
	       "<t:AdditionalProperties>"
	       '<t:FieldURI FieldURI="folder:DisplayName"/>'
	       '<t:FieldURI FieldURI="folder:FolderClass"/>'
	       "</t:AdditionalProperties></m:FolderShape><m:FolderIds>%s%s"
	       "</m:FolderIds></m:GetFolder>" %
	       (dist("inbox"), dist("calendar")), ())
	yield ("createfolder",
	       lambda s: "<m:CreateFolder><m:ParentFolderId>%s</m:ParentFolderId>"
	       "<m:Folders><t:Folder><t:DisplayName>%s-new</t:DisplayName>"
	       "</t:Folder></m:Folders></m:CreateFolder>" %
	       (dist("msgfolderroot"), FOLDER), (("folder", "FolderId"), ))
	yield ("updatefolder", lambda s:
	       "<m:UpdateFolder><m:FolderChanges><t:FolderChange>%s<t:Updates>"
	       '<t:SetFolderField><t:FieldURI FieldURI="folder:DisplayName"/>'
	       "<t:Folder><t:DisplayName>%s</t:DisplayName></t:Folder>"
	       "</t:SetFolderField></t:Updates></t:FolderChange>"
	       "</m:FolderChanges></m:UpdateFolder>" %
	       (ref("FolderId", s.get("folder")), FOLDER), (("folder",
	                                                     "FolderId"), ))
	yield ("findfolder",
	       lambda s: '<m:FindFolder Traversal="Shallow"><m:FolderShape>'
	       "<t:BaseShape>IdOnly</t:BaseShape><t:AdditionalProperties>"
	       '<t:FieldURI FieldURI="folder:DisplayName"/>'
	       '<t:FieldURI FieldURI="folder:TotalCount"/>'
	       "</t:AdditionalProperties></m:FolderShape><m:Restriction>"
	       '<t:IsEqualTo><t:FieldURI FieldURI="folder:DisplayName"/>'
	       '<t:FieldURIOrConstant><t:Constant Value="%s"/>'
	       "</t:FieldURIOrConstant></t:IsEqualTo></m:Restriction>"
	       "<m:ParentFolderIds>%s</m:ParentFolderIds></m:FindFolder>" %
	       (FOLDER, dist("msgfolderroot")), ())
	yield ("createitem_message", lambda s:
	       '<m:CreateItem MessageDisposition="SaveOnly"><m:SavedItemFolderId>'
	       "%s</m:SavedItemFolderId><m:Items><t:Message>"
	       "<t:Subject>golden one</t:Subject>"
	       '<t:Body BodyType="HTML">&lt;p&gt;golden body&lt;/p&gt;</t:Body>'
	       "<t:Categories><t:String>Red</t:String><t:String>Blue</t:String>"
	       "</t:Categories><t:Importance>High</t:Importance>"
	       "<t:ToRecipients>%s</t:ToRecipients>"
	       "<t:CcRecipients>%s</t:CcRecipients>"
	       "</t:Message></m:Items></m:CreateItem>" %
	       (ref("FolderId", s.get("folder")), mailbox(user), mailbox(other)),
	       (("msg", "ItemId"), ))
	yield ("getitem_message",
	       lambda s: get_item(s.get("msg"), "AllProperties", MSG_FIELDS), ())
	yield ("updateitem_message", lambda s: update(
	    s.get("msg"),
	    set_field("item:Subject", "Message",
	              "<t:Subject>golden two</t:Subject>") + set_field(
	                  "item:Body", "Message",
	                  '<t:Body BodyType="Text">plain golden</t:Body>') +
	    set_field("item:Categories", "Message",
	              "<t:Categories><t:String>Green</t:String></t:Categories>") +
	    set_field(
	        "message:ToRecipients", "Message",
	        "<t:ToRecipients>%s%s</t:ToRecipients>" %
	        (mailbox(other), mailbox(user))) + set_field(
	            "message:IsRead", "Message", "<t:IsRead>true</t:IsRead>"
	        ) + '<t:DeleteItemField><t:FieldURI FieldURI="item:Importance"/>'
	    "</t:DeleteItemField>"), (("msg", "ItemId"), ))
	yield ("updateitem_flag", lambda s: update(
	    s.get("msg"),
	    set_field(
	        "item:Flag", "Message",
	        "<t:Flag><t:FlagStatus>Flagged</t:FlagStatus>"
	        "<t:StartDate>2031-03-03T00:00:00Z</t:StartDate>"
	        "<t:DueDate>2031-03-04T00:00:00Z</t:DueDate></t:Flag>")),
	       (("msg", "ItemId"), ))
	yield ("updateitem_flag_complete", lambda s: update(
	    s.get("msg"),
	    set_field(
	        "item:Flag", "Message",
	        "<t:Flag><t:FlagStatus>Complete</t:FlagStatus>"
	        "<t:CompleteDate>2031-03-05T00:00:00Z</t:CompleteDate>"
	        "</t:Flag>")), (("msg", "ItemId"), ))
	yield ("updateitem_bad_recipient", lambda s: update(
	    s.get("msg"),
	    set_field(
	        "message:CcRecipients", "Message",
	        "<t:CcRecipients>%s<t:Mailbox><t:Name>none</t:Name>"
	        "<t:RoutingType>NOPE</t:RoutingType></t:Mailbox>"
	        "</t:CcRecipients>" % mailbox(other))), ())
	yield ("updateitem_bad_flag", lambda s: update(
	    s.get("msg"),
	    set_field("item:Flag", "Message",
	              "<t:Flag><t:FlagStatus>Nope</t:FlagStatus></t:Flag>")), ())
	yield ("getitem_message_2",
	       lambda s: get_item(s.get("msg"), "AllProperties", MSG_FIELDS), ())
	yield ("createattachment",
	       lambda s: "<m:CreateAttachment><m:ParentItemId %s/><m:Attachments>"
	       "<t:FileAttachment><t:Name>golden.txt</t:Name>"
	       "<t:ContentType>text/plain</t:ContentType>"
	       "<t:Content>Z29sZGVuIGF0dGFjaG1lbnQK</t:Content>"
	       "</t:FileAttachment></m:Attachments></m:CreateAttachment>" % attrs(
	           s.get("msg")), (("att", "AttachmentId"), ))
	yield ("getattachment",
	       lambda s: "<m:GetAttachment><m:AttachmentIds>%s</m:AttachmentIds>"
	       "</m:GetAttachment>" % ref("AttachmentId", s.get("att")), ())
	yield ("getitem_attachments", lambda s: get_item(
	    s.get("msg"), "IdOnly",
	    '<t:AdditionalProperties><t:FieldURI FieldURI="item:Attachments"/>'
	    '<t:FieldURI FieldURI="item:HasAttachments"/>'
	    "</t:AdditionalProperties>"), (("msg", "ItemId"), ))
	yield (
	    "deleteattachment",
	    lambda s: "<m:DeleteAttachment><m:AttachmentIds>%s</m:AttachmentIds>"
	    "</m:DeleteAttachment>" % ref("AttachmentId", s.get("att")), ())
	yield ("createitem_second", lambda s:
	       '<m:CreateItem MessageDisposition="SaveOnly"><m:SavedItemFolderId>'
	       "%s</m:SavedItemFolderId><m:Items><t:Message>"
	       "<t:Subject>golden three</t:Subject>"
	       '<t:Body BodyType="Text">second</t:Body>'
	       "</t:Message></m:Items></m:CreateItem>" % ref(
	           "FolderId", s.get("folder")), (("msg2", "ItemId"), ))
	yield ("finditem",
	       lambda s: '<m:FindItem Traversal="Shallow"><m:ItemShape>'
	       "<t:BaseShape>IdOnly</t:BaseShape><t:AdditionalProperties>"
	       '<t:FieldURI FieldURI="item:Subject"/>'
	       '<t:FieldURI FieldURI="item:Categories"/>'
	       '<t:FieldURI FieldURI="message:IsRead"/>'
	       "</t:AdditionalProperties></m:ItemShape>"
	       '<m:IndexedPageItemView MaxEntriesReturned="10" Offset="0" '
	       'BasePoint="Beginning"/><m:SortOrder>'
	       '<t:FieldOrder Order="Descending">'
	       '<t:FieldURI FieldURI="item:Subject"/></t:FieldOrder>'
	       "</m:SortOrder><m:ParentFolderIds>%s</m:ParentFolderIds>"
	       "</m:FindItem>" % ref("FolderId", s.get("folder")), ())
	yield (
	    "finditem_restricted",
	    lambda s: '<m:FindItem Traversal="Shallow"><m:ItemShape>'
	    "<t:BaseShape>IdOnly</t:BaseShape><t:AdditionalProperties>"
	    '<t:FieldURI FieldURI="item:Subject"/>'
	    "</t:AdditionalProperties></m:ItemShape><m:Restriction>"
	    '<t:Contains ContainmentMode="Substring" '
	    'ContainmentComparison="IgnoreCase">'
	    '<t:FieldURI FieldURI="item:Subject"/><t:Constant Value="THREE"/>'
	    "</t:Contains></m:Restriction><m:ParentFolderIds>%s"
	    "</m:ParentFolderIds></m:FindItem>" % ref("FolderId", s.get("folder")),
	    ())
	yield ("syncfolderitems", lambda s:
	       "<m:SyncFolderItems><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape>"
	       '<t:AdditionalProperties><t:FieldURI FieldURI="item:Subject"/>'
	       "</t:AdditionalProperties></m:ItemShape><m:SyncFolderId>%s"
	       "</m:SyncFolderId><m:MaxChangesReturned>10</m:MaxChangesReturned>"
	       "</m:SyncFolderItems>" % ref("FolderId", s.get("folder")), ())
	yield ("createitem_event",
	       lambda s: '<m:CreateItem SendMeetingInvitations="SendToNone">'
	       "<m:SavedItemFolderId>%s</m:SavedItemFolderId><m:Items>"
	       "<t:CalendarItem><t:Subject>golden series</t:Subject>"
	       '<t:Body BodyType="Text">series</t:Body>'
	       "<t:Start>2031-03-03T09:00:00Z</t:Start>"
	       "<t:End>2031-03-03T10:00:00Z</t:End>"
	       "<t:Location>room</t:Location>"
	       "<t:RequiredAttendees>%s</t:RequiredAttendees>"
	       "<t:Recurrence>%s</t:Recurrence>"
	       "</t:CalendarItem></m:Items></m:CreateItem>" %
	       (dist("calendar"), "<t:Attendee>%s</t:Attendee>" % mailbox(other),
	        WEEKLY), (("event", "ItemId"), ))
	yield ("getitem_event",
	       lambda s: get_item(s.get("event"), "AllProperties", EVENT_FIELDS),
	       ())
	yield ("updateitem_event", lambda s: update(
	    s.get("event"),
	    set_field("calendar:Recurrence", "CalendarItem",
	              "<t:Recurrence>%s</t:Recurrence>" % DAILY) + set_field(
	                  "calendar:RequiredAttendees", "CalendarItem",
	                  "<t:RequiredAttendees>%s</t:RequiredAttendees>" %
	                  (ATTENDEES %
	                   (mailbox(user), mailbox(other)))) + set_field(
	                       "calendar:OptionalAttendees", "CalendarItem",
	                       "<t:OptionalAttendees><t:Attendee>%s</t:Attendee>"
	                       "</t:OptionalAttendees>" % mailbox(other)) +
	    set_field("calendar:Start", "CalendarItem",
	              "<t:Start>2031-03-03T11:00:00Z</t:Start>") + set_field(
	                  "calendar:End", "CalendarItem",
	                  "<t:End>2031-03-03T12:30:00Z</t:End>"),
	    ' SendMeetingInvitationsOrCancellations="SendToNone"'), (("event",
	                                                              "ItemId"), ))
	yield ("getitem_event_2",
	       lambda s: get_item(s.get("event"), "AllProperties", EVENT_FIELDS),
	       ())
	yield ("updateitem_event_bad_attendee", lambda s: update(
	    s.get("event"),
	    set_field("item:Subject", "CalendarItem",
	              "<t:Subject>golden series two</t:Subject>") + set_field(
	                  "calendar:RequiredAttendees", "CalendarItem",
	                  "<t:RequiredAttendees><t:Attendee>%s</t:Attendee>"
	                  "<t:Attendee><t:Nope/></t:Attendee>"
	                  "</t:RequiredAttendees>" % mailbox(user)),
	    ' SendMeetingInvitationsOrCancellations="SendToNone"'), ())
	yield ("updateitem_event_bad_recurrence", lambda s: update(
	    s.get("event"),
	    set_field(
	        "calendar:Recurrence", "CalendarItem",
	        "<t:Recurrence><t:DailyRecurrence><t:Interval>x"
	        "</t:Interval></t:DailyRecurrence></t:Recurrence>") + set_field(
	            "calendar:Recurrence", "CalendarItem",
	            "<t:Recurrence>%s</t:Recurrence>" % WEEKLY),
	    ' SendMeetingInvitationsOrCancellations="SendToNone"'), ())
	yield ("getitem_event_3",
	       lambda s: get_item(s.get("event"), "AllProperties", EVENT_FIELDS),
	       ())
	yield ("createitem_send", lambda s:
	       '<m:CreateItem MessageDisposition="SaveOnly"><m:SavedItemFolderId>'
	       "%s</m:SavedItemFolderId><m:Items><t:Message>"
	       "<t:Subject>golden sent</t:Subject>"
	       '<t:Body BodyType="Text">sent</t:Body>'
	       "<t:ToRecipients>%s</t:ToRecipients>"
	       "</t:Message></m:Items></m:CreateItem>" %
	       (dist("drafts"), mailbox(user)), (("send", "ItemId"), ))
	yield ("senditem", lambda s:
	       '<m:SendItem SaveItemToFolder="true"><m:ItemIds>%s</m:ItemIds>'
	       "<m:SavedItemFolderId>%s</m:SavedItemFolderId></m:SendItem>" %
	       (ref("ItemId", s.get("send")), ref("FolderId", s.get("folder"))),
	       ())
	yield ("getitem_bad_id", lambda s: get_item(("AAAA", None)), ())
	yield ("getoof", lambda s:
	       "<m:GetUserOofSettingsRequest><t:Mailbox><t:Address>%s</t:Address>"
	       "</t:Mailbox></m:GetUserOofSettingsRequest>" % user, ())
	yield ("setoof", lambda s: oof(user, "Enabled"), ())
	yield ("getoof_2", lambda s:
	       "<m:GetUserOofSettingsRequest><t:Mailbox><t:Address>%s</t:Address>"
	       "</t:Mailbox></m:GetUserOofSettingsRequest>" % user, ())
	yield ("setoof_off", lambda s: oof(user, "Disabled"), ())
	yield ("setoof_denied", lambda s: oof(other, "Disabled"), ())
	yield ("getrules", lambda s: "<m:GetInboxRules/>", ())
	yield ("createrule",
	       lambda s: "<m:UpdateInboxRules><m:RemoveOutlookRuleBlob>false"
	       "</m:RemoveOutlookRuleBlob><m:Operations><t:CreateRuleOperation>"
	       "<t:Rule><t:DisplayName>golden rule</t:DisplayName>"
	       "<t:Priority>1</t:Priority><t:IsEnabled>true</t:IsEnabled>"
	       "<t:Conditions><t:ContainsSubjectStrings>"
	       "<t:String>golden-rule-subject</t:String>"
	       "</t:ContainsSubjectStrings></t:Conditions><t:Actions>"
	       "<t:MarkAsRead>true</t:MarkAsRead>"
	       "<t:StopProcessingRules>true</t:StopProcessingRules>"
	       "</t:Actions></t:Rule></t:CreateRuleOperation></m:Operations>"
	       "</m:UpdateInboxRules>", ())
	yield ("getrules_2", lambda s: "<m:GetInboxRules/>", ())


def rule_ids(text):
	"""The ids of the rules this script made."""
	out = []
	for rule in re.findall(r"<(?:\w+:)?Rule>.*?</(?:\w+:)?Rule>", text, re.S):
		ident = re.search(r"<(?:\w+:)?RuleId>([^<]*)<", rule)
		if ident is not None and "golden rule" in rule:
			out.append(ident.group(1))
	return out


def cleanup(server, state, rules):
	"""Remove what the run made. Returns (name, status, text) per call."""
	calls = []
	if rules:
		ops = "".join("<t:DeleteRuleOperation><t:RuleId>%s</t:RuleId>"
		              "</t:DeleteRuleOperation>" % r for r in rules)
		calls.append(
		    ("deleterule", "<m:UpdateInboxRules><m:RemoveOutlookRuleBlob>false"
		     "</m:RemoveOutlookRuleBlob><m:Operations>%s"
		     "</m:Operations></m:UpdateInboxRules>" % ops))
	ids = [
	    ref("ItemId", (state[k][0], None)) for k in ("event", "send")
	    if state.get(k) is not None
	]
	if ids:
		calls.append(
		    ("deleteitem", '<m:DeleteItem DeleteType="HardDelete" '
		     'SendMeetingCancellations="SendToNone">'
		     "<m:ItemIds>%s</m:ItemIds></m:DeleteItem>" % "".join(ids)))
	if state.get("folder") is not None:
		calls.append(("deletefolder",
		              '<m:DeleteFolder DeleteType="HardDelete"><m:FolderIds>'
		              "%s</m:FolderIds></m:DeleteFolder>" %
		              ref("FolderId", (state["folder"][0], None))))
	return [(name, ) + server.call(body) for name, body in calls]


def run(server, user, other):
	"""All requests in order. Returns a list of (name, stored text)."""
	state = {}
	rules = []
	out = []
	try:
		for i, (name, make, wanted) in enumerate(steps(user, other)):
			status, text = server.call(make(state))
			for key, element in wanted:
				ident = first_id(text, element)
				if ident is not None:
					state[key] = ident
			if name == "getrules_2":
				rules = rule_ids(text)
			out.append(("%02d_%s" % (i, name), mask(status, text)))
	finally:
		base = len(out)
		for j, (name, status, text) in enumerate(cleanup(server, state,
		                                                 rules)):
			out.append(("%02d_%s" % (base + j, name), mask(status, text)))
	return out


def main():
	ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
	ap.add_argument("--url",
	                required=True,
	                help="https base URL of the server")
	ap.add_argument("--user",
	                required=True,
	                help="address of the test mailbox")
	ap.add_argument("--other",
	                required=True,
	                help="address of a second test mailbox, used as a "
	                "recipient and for the denied out of office change")
	ap.add_argument("--insecure",
	                action="store_true",
	                help="do not verify the certificate, for test hosts")
	mode = ap.add_mutually_exclusive_group(required=True)
	mode.add_argument("--capture", metavar="DIR", help="store the answers")
	mode.add_argument("--compare",
	                  metavar="DIR",
	                  help="compare the answers with a stored run")
	args = ap.parse_args()

	password = sys.stdin.readline().rstrip("\r\n")
	if not password:
		ap.error("expected the password on standard input")
	result = run(Server(args.url, args.user, password, args.insecure),
	             args.user, args.other)
	if args.capture:
		os.makedirs(args.capture, exist_ok=True)
		for name, text in result:
			with open(os.path.join(args.capture, name + ".xml"),
			          "w",
			          encoding="utf-8") as fp:
				fp.write(text)
		print("%d answers stored in %s" % (len(result), args.capture))
		return 0
	differ = 0
	seen = set()
	for name, text in result:
		seen.add(name + ".xml")
		path = os.path.join(args.compare, name + ".xml")
		try:
			with open(path, encoding="utf-8") as fp:
				old = fp.read()
		except FileNotFoundError:
			old = ""
		if old == text:
			continue
		differ += 1
		sys.stdout.writelines(
		    difflib.unified_diff(old.splitlines(True), text.splitlines(True),
		                         path, name + " (now)"))
	for name in sorted(set(os.listdir(args.compare)) - seen):
		differ += 1
		print("%s: no such answer in this run" % name)
	print("%d of %d answers differ" % (differ, len(result)))
	return 1 if differ else 0


if __name__ == "__main__":
	sys.exit(main())
