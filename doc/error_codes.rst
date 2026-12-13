..
        SPDX-License-Identifier: CC-BY-SA-4.0 or-later
        SPDX-FileCopyrightText: 2021-2022 grommunio GmbH

Error decoder tool
==================

Useful utility from `MSDN
<https://learn.microsoft.com/en-us/windows/win32/debug/system-error-code-lookup-tool>`_.

.. code-block:: text

	$ ./Err_6.4.5.exe 0x80070057
	# for hex 0x80070057 / decimal -2147024809
	  COR_E_ARGUMENT                         corerror.h
	# An argument does not meet the contract of the method.
	  DDERR_INVALIDPARAMS                    ddraw.h
	  DIERR_INVALIDPARAM                     dinput.h
	  DSERR_INVALIDPARAM                     dsound.h
	  STIERR_INVALID_PARAM                   stierr.h
	  DRM_E_INVALIDARG                       windowsplayready.h
	  E_INVALIDARG                           winerror.h
	# One or more arguments are invalid
	#
	# as an HRESULT: Severity: FAILURE (1), FACILITY_WIN32 (0x7), Code 0x57
	#
	# for hex 0x57 / decimal 87
	  ERROR_INVALID_PARAMETER               winerror.h
	# The parameter is incorrect

The Gromox source tree comes with a bunch of error mnemonics and they can be
greped for (`git grep -e 80070057`), but it only carries few and topical to
MAPI.


Synchronization Log
===================

.. code-block:: text

	18:14:35 Synchronizer Version 16.0.5197
	18:14:35 Synchronizing Mailbox 'User Name'
	18:14:35 Synchronizing local changes in folder 'Kalender'
	18:14:35 Uploading to server '63545368-4067-726f-6d6d-756e1f000000@domain.example'
	18:14:35 Error synchronizing message 'Test-in-shared-cal'
	18:14:35 		 [80070057-501-80070057-322]
	18:14:35 		 The client operation failed.
	18:14:35 		 Microsoft Exchange Information Store
	18:14:35 		 For more information on this failure, click the URL below:
	18:14:35 		 http://www.microsoft.com/support/prodredirect/outlook2000_us.asp?err=80070057-501-80070057-322
	18:14:35 Moved a message that failed synchronization to 'Lokale Fehler'. Message subject -> 'Test-in-shared-cal'. You can view  this message in your offline folder only.
	18:14:35 Downloading from server '63545368-4067-726f-6d6d-756e1f000000@domain.example'
	18:14:35 Done
	# other examples
	# [80040803-30141506-0-533]
	# [80004005-501-FFFFFEAE-324]
	# [80004005-501-4B9-560]

.. code-block:: text

	# Exchange log
	Error is [0x80070005-0x000004dc-0x00000524].
	Exchange response headers:
	0: ropSetProps (10) Processed(1) Completed(0)
	      ROP result: 0
	      Response codes: 0
	1: ropSetProps (10) Processed(1) Completed(0)
	      ROP result: 0
	      Response codes: 0
	2: ropFlushRecipients (14) Processed(1) Completed(0)
	      ROP result: 0
	      Response codes: 0
	3: ropSetProps (10) Processed(1) Completed(0)
	      ROP result: 0
	      Response codes: 0
	4: ropTransportSend (74) Processed(1) Completed(0)
	      ROP result: 0
	      Response codes: 1244 [0x4dc]

Components of the sync error number vector:

# first error code / local side (e.g. MSMAPI): operation error code
  * 0x80070057: MAPI_E_INVALID_PARAMETER
  * 0x800408__: [Used by syncer]
    * 0x80040803: SYNC_E_NO_PARENT
    * 0x80040818
    * 0x80040827
    * 0x80040871
    * 0x80040872
    * 0x80040874 [Data format is wrong]
# component error/location code
  * 501: synchronization
  * 0x3014____: [MSPST32.DLL codes]
    * 0x30141501 PR_SOURCE_KEY was not exactly size 22
    * 0x30141502 PR_PARENT_SOURCE_KEY was not exactly size 22
    * 0x30141503 PR_CHANGE_KEY too short (needs to be at least size 17)
    * 0x30141504 PCL not quite right
    * 0x30141505 One or more properties were missing. Need all of:
      {PR_SOURCE_KEY, PR_PARENT_SOURCE_KEY, PR_DISPLAY_NAME, PR_CHANGE_KEY, PCL}
    * 0x30141506 PR_PARENT_SOURCE_KEY somehow not found in internal PST maps
# second error code (e.g. ROP result)
  * 0x4B9: ecNullObject
  * 0x80070057: MAPI_E_INVALID_PARAMETER
  * 0xFFFFFEAE: JET_errBadParentPageLink
# context code (possibly the "response code")

The synchronization log messages contain a URL that has long been defunct but
never updated. (outlook2000_us.asp is really telling.)


Send and Receive dialog
=======================

.. code-block:: text

	x of y Tasks have completed successfully.

	Task 'Synchronizing subscribed folders for user@domain.example`
	reported error (0x80048002) : 'This task was cancelled before it was
	completed.'

	Task '...' reported error (0x800CCC0D) : 'Cannot find the email server.
	Verify the server information in your account properties.'

	Task '...' reported error (0x80042108) : 'Outlook is unable to connect to your
	incoming )POP3) e-mail server. If you continue to receive this message, contact
	your server administrator or Internet service provider (ISP).'

	Fehler (0x80190194) beim Ausführen der Aufgabe "user@domain.example":
	"Ein unerwarteter Fehler ist aufgetreten."

	Fehler (0x80200011) beim Ausführen der Aufgabe "user@domain.example":
	"Fehler beim Ausführen der Operation."

The error decoder is a hit-and-miss in this regard. 0x80190194 was recognized,
0x800ccc0d was not.


RPC Auxiliary Error Info
========================

When ROPs fail, Exchange Server appends an AUX block of type 0x49
(AUX_TYPE_EXCEPTION_TRACE) which contains an error log and stack
trace of the server:

.. code-block:: text

	Microsoft.Exchange.Data.Storage.StoragePermanentException: Die benannten Eigenschaften können nicht aus den angegebenen Eigenschaftentags abgerufen werden. ---> Microsoft.Mapi.MapiExceptionRpcBufferTooSmall: MapiExceptionRpcBufferTooSmall: Unable to get names from property IDs. (hr=0x80004005, ec=1149)
	Diagnostic context:
	Lid: 55847   EMSMDBPOOL.EcPoolSessionDoRpc called [length=132]
	Lid: 43559   EMSMDBPOOL.EcPoolSessionDoRpc returned [ec=0x0][length=158][latency=1]
	Lid: 52176   ClientVersion: 15.2.2562.57
	Lid: 50032   ServerVersion: 15.2.2562.6057
	Lid: 35180
	Lid: 23226   --- ROP Parse Start ---
	Lid: 27962   ROP: ropOpenFolder [2]
	Lid: 27962   ROP: ropBufferTooSmall [255]
	Lid: 55847   EMSMDBPOOL.EcPoolSessionDoRpc called [length=116]
	Lid: 43559   EMSMDBPOOL.EcPoolSessionDoRpc returned [ec=0x47D][length=146][latency=2]
	Lid: 32881   StoreEc: 0x47D
	Lid: 50035
	Lid: 64625   StoreEc: 0x47D
	Lid: 52176   ClientVersion: 15.2.2562.57
	Lid: 50032   ServerVersion: 15.2.2562.6057
	Lid: 50128
	Lid: 1494    ---- Remote Context Beg ----
	Lid: 60568   StoreEc: 0x47D
	Lid: 1750    ---- Remote Context End ----
	Lid: 1494    ---- Remote Context Beg ----
	Lid: 60568   StoreEc: 0x47D
	Lid: 1750    ---- Remote Context End ----
	Lid: 50288
	Lid: 23354   StoreEc: 0x47D
	Lid: 35180
	Lid: 25913
	Lid: 21817   ROP Failure: 0x47D
	Lid: 22993
	Lid: 16849   StoreEc: 0x47D
	Lid: 63088
	Lid: 40704   StoreEc: 0x47D
   bei Microsoft.Mapi.MapiExceptionHelper.InternalThrowIfErrorOrWarning(String message, Int32 hresult, Boolean allowWarnings, Int32 ec, DiagnosticContext diagCtx, Exception innerException)
   bei Microsoft.Mapi.MapiExceptionHelper.ThrowIfError(String message, Int32 hresult, IExInterface iUnknown, Exception innerException)
   bei Microsoft.Mapi.MapiProp.GetNamesFromIDs(Guid guidPropSet, Int32 ulFlags, ICollection`1 tags)
   bei Microsoft.Mapi.MapiStore.GetNamesFromIDs(Guid guidPropSet, Int32 ulFlags, ICollection`1 tags)
   bei Microsoft.Mapi.MapiProp.GetNamesFromIDs(Guid guidPropSet, GetNamesFromIDsFlags flags)
   bei Microsoft.Exchange.Data.Storage.NamedPropConverter.MapiGetNamesFromGuid(IStoreSession session, MapiProp mapiProp, Guid guid, Boolean skipKindString, Boolean skipKindId)
   --- Ende der internen Ausnahmestapelüberwachung ---
   bei Microsoft.Exchange.Data.Storage.NamedPropConverter.MapiGetNamesFromGuid(IStoreSession session, MapiProp mapiProp, Guid guid, Boolean skipKindString, Boolean skipKindId)
   bei Microsoft.Exchange.Data.Storage.NamedPropConverter.GetNamesFromGuid(IStoreSession session, Guid guid, Boolean skipKindString, Boolean skipKindId)
   bei Microsoft.Exchange.RpcClientAccess.Handler.PropertyServerObject.GetNamedProperties(Nullable`1 propertyGuid, Boolean skipKindString, Boolean skipKindId, PropertyId[]& propertyIds, NamedProperty[]& namedProperties)
   bei Microsoft.Exchange.RpcClientAccess.Handler.RopHandler.<>c__DisplayClass108_0.<QueryNamedProperties>b__0()
   bei Microsoft.Exchange.RpcClientAccess.Handler.ExceptionTranslator.TryExecuteCatchAndTranslateExceptions[TResult](Func`1 protectedCode, Func`2 errorCodeExtractor, Boolean noThrow, TResult& result, Exception& exception, ErrorCode& errorCode)
