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

#include "avreceiveradapter_fuzzer.h"

#include <memory>
#include <string>

#include "2.0/include/av_receiver_engine_adapter.h"
#include "fuzzer/FuzzedDataProvider.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
constexpr size_t MAX_STRING_SIZE = 128;

class FuzzAVReceiverAdapterCallback : public AVReceiverAdapterCallback {
public:
    void OnEngineEvent(DScreenEventType event, const std::string &content) override
    {
        (void)event;
        (void)content;
    }

    void OnEngineMessage(const std::shared_ptr<AVTransMessage> &message) override
    {
        (void)message;
    }

    void OnEngineDataDone(const std::shared_ptr<AVTransBuffer> &buffer) override
    {
        (void)buffer;
    }
};
}

void AVReceiverAdapterFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    std::shared_ptr<AVTransReceiverAdapter> adapter = std::make_shared<AVTransReceiverAdapter>();
    std::string peerDevId = dataProvider.ConsumeRandomLengthString(MAX_STRING_SIZE);
    std::string content = dataProvider.ConsumeRandomLengthString(MAX_STRING_SIZE);
    IAVEngineProvider *providerPtr = nullptr;
    (void)adapter->Initialize(providerPtr, peerDevId);
    (void)adapter->Start();
    (void)adapter->Stop();
    (void)adapter->SetParameter(AVTransTag::VIDEO_FRAME_RATE, content);
    uint32_t messageType = dataProvider.ConsumeIntegral<uint32_t>();
    std::shared_ptr<AVTransMessage> message = std::make_shared<AVTransMessage>(messageType, content, peerDevId);
    (void)adapter->SendMessageToRemote(message);
    (void)adapter->RegisterAdapterCallback(nullptr);
    AVTransEvent event = {};
    event.type = static_cast<EventType>(dataProvider.ConsumeIntegral<int32_t>());
    event.peerDevId = peerDevId;
    event.content = content;
    (void)adapter->OnReceiverEvent(event);
    (void)adapter->OnMessageReceived(message);
    std::shared_ptr<AVTransBuffer> buffer = nullptr;
    (void)adapter->OnDataAvailable(buffer);
    std::shared_ptr<AVReceiverAdapterCallback> callback = std::make_shared<FuzzAVReceiverAdapterCallback>();
    (void)adapter->RegisterAdapterCallback(callback);
    event.type = EventType::EVENT_START_SUCCESS;
    (void)adapter->OnReceiverEvent(event);
    event.type = EventType::EVENT_CHANNEL_CLOSED;
    (void)adapter->OnReceiverEvent(event);
    event.type = EventType::EVENT_REMOTE_ERROR;
    (void)adapter->OnReceiverEvent(event);
    (void)adapter->OnMessageReceived(message);
    (void)adapter->OnDataAvailable(buffer);
    (void)adapter->Release();
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::AVReceiverAdapterFuzzTest(data, size);
    return 0;
}
