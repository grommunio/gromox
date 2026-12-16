// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2022-2024 grommunio GmbH
// This file is part of Gromox.
#pragma once
#include "../wsbase/ops.hpp"
#include "../wsbase/structures.hpp"
#include "plugin.hpp"

namespace tinyxml2 {
class XMLElement;
}

namespace gromox::EWS::Requests {

using namespace wsbase::Requests;

#define EWSFUNC(in) void process(gromox::EWS::Structures::in &&, tinyxml2::XMLElement *, const gromox::EWS::EWSContext &)
#define EWSFUNC_NC(in) void process(gromox::EWS::Structures::in &&, tinyxml2::XMLElement *, gromox::EWS::EWSContext &)

EWSFUNC_NC(mConvertIdRequest);
EWSFUNC(mCreateAttachmentRequest);
EWSFUNC(mCreateFolderRequest);
EWSFUNC(mCreateItemRequest);
EWSFUNC(mCreateUserConfigurationRequest);
EWSFUNC(mDeleteAttachmentRequest);
EWSFUNC(mDeleteFolderRequest);
EWSFUNC(mDeleteItemRequest);
EWSFUNC(mDeleteUserConfigurationRequest);
EWSFUNC(mEmptyFolderRequest);
EWSFUNC_NC(mEndSearchSessionRequest);
EWSFUNC_NC(mExecuteSearchRequest);
EWSFUNC(mFindFolderRequest);
EWSFUNC(mFindItemRequest);
EWSFUNC(mFindPeopleRequest);
EWSFUNC(mAddDelegateRequest);
EWSFUNC(mAddEntityFeedbackRequest);
EWSFUNC(mGetAppManifestsRequest);
EWSFUNC(mGetAppMarketplaceUrlRequest);
EWSFUNC(mGetUnifiedGroupsSettingsRequest);
EWSFUNC(mGetAttachmentRequest);
EWSFUNC(mGetDelegateRequest);
EWSFUNC(mGetEventsRequest);
EWSFUNC(mGetFolderRequest);
EWSFUNC(mGetInboxRulesRequest);
EWSFUNC(mGetItemRequest);
EWSFUNC(mGetMailTipsRequest);
EWSFUNC(mGetPersonaRequest);
EWSFUNC(mGetRoomListsRequest);
EWSFUNC(mGetRoomsRequest);
EWSFUNC_NC(mGetSearchSuggestionsRequest);
EWSFUNC(mGetServerTimeZonesRequest);
EWSFUNC(mGetServiceConfigurationRequest);
EWSFUNC_NC(mGetStreamingEventsRequest);
EWSFUNC(mGetUserAvailabilityRequest);
EWSFUNC(mGetUserConfigurationRequest);
EWSFUNC(mGetUserOofSettingsRequest);
EWSFUNC_NC(mGetUserPhotoRequest);
EWSFUNC(mMarkAsJunkRequest);
void process(const Structures::mBaseMoveCopyFolder &, tinyxml2::XMLElement *, const gromox::EWS::EWSContext &);
void process(const Structures::mBaseMoveCopyItem &, tinyxml2::XMLElement *, const gromox::EWS::EWSContext &);
EWSFUNC(mRemoveDelegateRequest);
EWSFUNC(mUpdateDelegateRequest);
EWSFUNC(mExpandDLRequest);
EWSFUNC(mResolveNamesRequest);
EWSFUNC(mSendItemRequest);
EWSFUNC(mSetUserOofSettingsRequest);
EWSFUNC_NC(mStartSearchSessionRequest);
EWSFUNC(mSubscribeRequest);
EWSFUNC(mSyncFolderHierarchyRequest);
EWSFUNC(mSyncFolderItemsRequest);
EWSFUNC(mUnsubscribeRequest);
EWSFUNC(mUpdateFolderRequest);
EWSFUNC(mUpdateInboxRulesRequest);
EWSFUNC(mUpdateItemRequest);
EWSFUNC(mUpdateUserConfigurationRequest);

#undef EWSFUNC

}
