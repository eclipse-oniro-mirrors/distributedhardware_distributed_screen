/*
 * Copyright (c) 2026 The OpenHarmony Project Authors
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "screendatachannel_fuzzer.h"

#include <memory>
#include <string>
#include <vector>

#include "data_buffer.h"
#include "dscreen_constants.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "nlohmann/json.hpp"
#include "screen_data_channel_impl.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
constexpr size_t MAX_STRING_SIZE = 128;
constexpr size_t MAX_BUFFER_SIZE = 1024;
constexpr uint32_t MAX_DIRTY_COUNT = 8;

DirtyRect ConsumeDirtyRect(FuzzedDataProvider &dataProvider)
{
    DirtyRect rect = {
        dataProvider.ConsumeIntegral<uint32_t>(),
        dataProvider.ConsumeIntegral<uint32_t>(),
        dataProvider.ConsumeIntegral<uint32_t>(),
        dataProvider.ConsumeIntegral<uint32_t>(),
        dataProvider.ConsumeIntegral<uint32_t>()
    };
    return rect;
}

nlohmann::json BuildDirtyJson(FuzzedDataProvider &dataProvider)
{
    nlohmann::json rectJson;
    uint32_t dirtySize = dataProvider.ConsumeIntegralInRange<uint32_t>(0, MAX_DIRTY_COUNT);
    rectJson["dirtySize"] = dirtySize;
    rectJson["dataType"] = dataProvider.ConsumeIntegral<int32_t>();
    for (uint32_t i = 0; i < dirtySize; i++) {
        rectJson[std::to_string(i)] = {
            {KEY_POINT_DIRTY_X, dataProvider.ConsumeIntegral<int32_t>()},
            {KEY_POINT_DIRTY_Y, dataProvider.ConsumeIntegral<int32_t>()},
            {KEY_POINT_DIRTY_W, dataProvider.ConsumeIntegral<int32_t>()},
            {KEY_POINT_DIRTY_H, dataProvider.ConsumeIntegral<int32_t>()},
            {KEY_POINT_DIRTY_SIZE, dataProvider.ConsumeIntegral<int32_t>()}
        };
    }
    return rectJson;
}
}

void ScreenDataChannelFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    std::string peerDevId = dataProvider.ConsumeRandomLengthString(MAX_STRING_SIZE);
    std::shared_ptr<ScreenDataChannelImpl> channel = std::make_shared<ScreenDataChannelImpl>(peerDevId);
    channel->SetJpegSessionFlag(dataProvider.ConsumeBool());
    (void)channel->CreateSession(nullptr);
    (void)channel->OpenSession(nullptr);
    (void)channel->CloseSession();
    (void)channel->SendData(nullptr);
    (void)channel->SendFullData(nullptr);
    (void)channel->SendDirtyData(nullptr);

    std::shared_ptr<DataBuffer> screenData = std::make_shared<DataBuffer>(
        dataProvider.ConsumeIntegralInRange<size_t>(0, MAX_BUFFER_SIZE));
    screenData->SetDataType(dataProvider.ConsumeIntegral<uint8_t>());
    uint32_t dirtyCount = dataProvider.ConsumeIntegralInRange<uint32_t>(0, MAX_DIRTY_COUNT);
    for (uint32_t i = 0; i < dirtyCount; i++) {
        screenData->AddDirtyRect(ConsumeDirtyRect(dataProvider));
    }
    nlohmann::json rectJson;
    channel->DirtyVecToJson(rectJson, screenData);
    channel->JsonToDirtyJson(rectJson, screenData);
    nlohmann::json fuzzJson = BuildDirtyJson(dataProvider);
    channel->JsonToDirtyJson(fuzzJson, screenData);

    int32_t sessionId = dataProvider.ConsumeIntegral<int32_t>();
    PeerSocketInfo peerSocketInfo = {};
    ShutdownReason reason = SHUTDOWN_REASON_UNKNOWN;
    channel->OnSessionOpened(sessionId, peerSocketInfo);
    channel->OnSessionClosed(sessionId, reason);
    channel->OnBytesReceived(sessionId, nullptr, dataProvider.ConsumeIntegral<uint32_t>());
    channel->OnStreamReceived(sessionId, nullptr, nullptr, nullptr);
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::ScreenDataChannelFuzzTest(data, size);
    return 0;
}
