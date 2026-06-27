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

#include "sourcetrans_fuzzer.h"

#include <memory>
#include <string>
#include <vector>

#include "data_buffer.h"
#include "dscreen_constants.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "screen_source_trans.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
constexpr size_t MAX_STRING_SIZE = 128;
constexpr uint8_t INVALID_CODEC_TYPE = 0xFF;
constexpr uint8_t INVALID_VIDEO_FORMAT = 0xFF;
const std::string DEFAULT_PEER_DEV_ID = "peerDevId";

VideoParam MakeValidVideoParam()
{
    VideoParam param;
    param.SetCodecType(VIDEO_CODEC_TYPE_VIDEO_H264);
    param.SetVideoFormat(VIDEO_DATA_FORMAT_NV12);
    param.SetVideoWidth(DSCREEN_MAX_VIDEO_DATA_WIDTH);
    param.SetVideoHeight(DSCREEN_MAX_VIDEO_DATA_HEIGHT);
    param.SetScreenWidth(DSCREEN_MAX_SCREEN_DATA_WIDTH);
    param.SetScreenHeight(DSCREEN_MAX_SCREEN_DATA_HEIGHT);
    return param;
}

VideoParam MakeInvalidCodecParam()
{
    VideoParam param = MakeValidVideoParam();
    param.SetCodecType(INVALID_CODEC_TYPE);
    return param;
}

VideoParam MakeInvalidFormatParam()
{
    VideoParam param = MakeValidVideoParam();
    param.SetVideoFormat(INVALID_VIDEO_FORMAT);
    return param;
}

VideoParam MakeOversizeVideoParam(FuzzedDataProvider &dataProvider)
{
    VideoParam param = MakeValidVideoParam();
    param.SetVideoWidth(DSCREEN_MAX_VIDEO_DATA_WIDTH + dataProvider.ConsumeIntegral<uint16_t>() + 1);
    param.SetVideoHeight(DSCREEN_MAX_VIDEO_DATA_HEIGHT + dataProvider.ConsumeIntegral<uint16_t>() + 1);
    param.SetScreenWidth(DSCREEN_MAX_SCREEN_DATA_WIDTH + dataProvider.ConsumeIntegral<uint16_t>() + 1);
    param.SetScreenHeight(DSCREEN_MAX_SCREEN_DATA_HEIGHT + dataProvider.ConsumeIntegral<uint16_t>() + 1);
    return param;
}
}

void ScreenSourceTransFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    std::shared_ptr<ScreenSourceTrans> sourceTrans = std::make_shared<ScreenSourceTrans>();
    VideoParam validParam = MakeValidVideoParam();
    VideoParam invalidCodecParam = MakeInvalidCodecParam();
    VideoParam invalidFormatParam = MakeInvalidFormatParam();
    VideoParam oversizeParam = MakeOversizeVideoParam(dataProvider);
    std::string peerDevId = DEFAULT_PEER_DEV_ID + dataProvider.ConsumeRandomLengthString(MAX_STRING_SIZE);
    std::string version = dataProvider.ConsumeRandomLengthString(MAX_STRING_SIZE);
    sourceTrans->SetScreenVersion(version);
    (void)sourceTrans->RegisterStateCallback(nullptr);
    (void)sourceTrans->SetUp(validParam, validParam, "");
    (void)sourceTrans->SetUp(invalidCodecParam, validParam, peerDevId);
    (void)sourceTrans->SetUp(invalidFormatParam, validParam, peerDevId);
    (void)sourceTrans->SetUp(oversizeParam, validParam, peerDevId);
    (void)sourceTrans->SetUp(validParam, invalidCodecParam, peerDevId);
    (void)sourceTrans->SetUp(validParam, invalidFormatParam, peerDevId);
    (void)sourceTrans->SetUp(validParam, oversizeParam, peerDevId);
    (void)sourceTrans->Start();
    (void)sourceTrans->Stop();
    (void)sourceTrans->Release();
    sourceTrans->OnSessionOpened();
    sourceTrans->OnSessionClosed();
    sourceTrans->OnDataReceived(nullptr);
    sptr<SurfaceBuffer> surfaceBuffer = nullptr;
    std::vector<OHOS::Rect> damages;
    sourceTrans->OnDamageProcessDone(surfaceBuffer, damages);
    std::shared_ptr<DataBuffer> dataBuffer = nullptr;
    sourceTrans->OnImageProcessDone(dataBuffer);
    sourceTrans->OnProcessorStateNotify(dataProvider.ConsumeIntegral<int32_t>());
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::ScreenSourceTransFuzzTest(data, size);
    return 0;
}
