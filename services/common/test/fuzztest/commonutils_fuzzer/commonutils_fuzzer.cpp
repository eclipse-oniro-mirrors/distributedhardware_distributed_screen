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

#include "commonutils_fuzzer.h"

#include <string>
#include <vector>

#include "data_buffer.h"
#include "dscreen_constants.h"
#include "dscreen_json_util.h"
#include "dscreen_maprelation.h"
#include "dscreen_util.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "nlohmann/json.hpp"
#include "video_param.h"

namespace OHOS {
namespace DistributedHardware {
void to_json(nlohmann::json &j, const DScreenMapRelation &dScreenMapRelation);

namespace {
constexpr size_t MAX_BUFFER_SIZE = 4096;
constexpr size_t MAX_STRING_SIZE = 256;
constexpr size_t GET_DATA_SIZE = 32;
const std::string FUZZ_KEY = "fuzzKey";

nlohmann::json BuildMixedJson(FuzzedDataProvider &dataProvider)
{
    nlohmann::json jsonObj;
    jsonObj[FUZZ_KEY] = dataProvider.ConsumeRandomLengthString(MAX_STRING_SIZE);
    jsonObj[KEY_SCREEN_WIDTH] = dataProvider.ConsumeIntegral<uint32_t>();
    jsonObj[KEY_SCREEN_HEIGHT] = dataProvider.ConsumeIntegral<uint32_t>();
    jsonObj[KEY_VIDEO_WIDTH] = dataProvider.ConsumeIntegral<uint32_t>();
    jsonObj[KEY_VIDEO_HEIGHT] = dataProvider.ConsumeIntegral<uint32_t>();
    jsonObj[KEY_FPS] = dataProvider.ConsumeFloatingPoint<double>();
    jsonObj[KEY_CODECTYPE] = dataProvider.ConsumeIntegral<uint16_t>();
    jsonObj[KEY_COLOR_FORMAT] = dataProvider.ConsumeIntegral<uint16_t>();
    jsonObj[KEY_PARTIALREFRESH] = dataProvider.ConsumeBool();
    jsonObj[KEY_DISPLAY_ID] = dataProvider.ConsumeIntegral<uint64_t>();
    jsonObj[KEY_SCREEN_ID] = dataProvider.ConsumeIntegral<uint64_t>();
    jsonObj[KEY_WIDTH] = dataProvider.ConsumeIntegral<int64_t>();
    jsonObj[KEY_HEIGHT] = dataProvider.ConsumeIntegral<int64_t>();
    jsonObj[KEY_POINT_START_X] = dataProvider.ConsumeIntegral<int64_t>();
    jsonObj[KEY_POINT_START_Y] = dataProvider.ConsumeIntegral<int64_t>();
    jsonObj[KEY_DISPLAY_RECT] = {
        {KEY_POINT_START_X, dataProvider.ConsumeIntegral<int64_t>()},
        {KEY_POINT_START_Y, dataProvider.ConsumeIntegral<int64_t>()},
        {KEY_WIDTH, dataProvider.ConsumeIntegral<int64_t>()},
        {KEY_HEIGHT, dataProvider.ConsumeIntegral<int64_t>()}
    };
    jsonObj[KEY_SCREEN_RECT] = {
        {KEY_POINT_START_X, dataProvider.ConsumeIntegral<int64_t>()},
        {KEY_POINT_START_Y, dataProvider.ConsumeIntegral<int64_t>()},
        {KEY_WIDTH, dataProvider.ConsumeIntegral<uint64_t>()},
        {KEY_HEIGHT, dataProvider.ConsumeIntegral<uint64_t>()}
    };
    jsonObj["array"] = nlohmann::json::array({dataProvider.ConsumeIntegral<int32_t>(), FUZZ_KEY});
    return jsonObj;
}

void FuzzJsonCheckers(const nlohmann::json &jsonObj)
{
    (void)IsString(jsonObj, FUZZ_KEY);
    (void)IsString(jsonObj, "missing");
    (void)IsUInt8(jsonObj, KEY_CODECTYPE);
    (void)IsInt32(jsonObj, KEY_WIDTH);
    (void)IsUInt32(jsonObj, KEY_SCREEN_WIDTH);
    (void)IsFloat(jsonObj, KEY_FPS);
    (void)IsInt64(jsonObj, KEY_HEIGHT);
    (void)IsUInt64(jsonObj, KEY_DISPLAY_ID);
    (void)IsArray(jsonObj, "array");
    (void)IsBool(jsonObj, KEY_PARTIALREFRESH);
}

void FuzzVideoParam(FuzzedDataProvider &dataProvider, const nlohmann::json &jsonObj)
{
    VideoParam videoParam;
    videoParam.SetScreenWidth(dataProvider.ConsumeIntegral<uint32_t>());
    videoParam.SetScreenHeight(dataProvider.ConsumeIntegral<uint32_t>());
    videoParam.SetVideoWidth(dataProvider.ConsumeIntegral<uint32_t>());
    videoParam.SetVideoHeight(dataProvider.ConsumeIntegral<uint32_t>());
    videoParam.SetFps(dataProvider.ConsumeFloatingPoint<double>());
    videoParam.SetCodecType(dataProvider.ConsumeIntegral<uint8_t>());
    videoParam.SetVideoFormat(dataProvider.ConsumeIntegral<uint8_t>());
    videoParam.SetPartialRefreshFlag(dataProvider.ConsumeBool());
    (void)videoParam.GetScreenWidth();
    (void)videoParam.GetScreenHeight();
    (void)videoParam.GetVideoWidth();
    (void)videoParam.GetVideoHeight();
    (void)videoParam.GetFps();
    (void)videoParam.GetCodecType();
    (void)videoParam.GetVideoFormat();
    (void)videoParam.GetPartialRefreshFlag();

    nlohmann::json serializedJson;
    to_json(serializedJson, videoParam);
    from_json(jsonObj, videoParam);
    from_json(serializedJson, videoParam);
}

void FuzzMapRelation(FuzzedDataProvider &dataProvider, const nlohmann::json &jsonObj)
{
    DScreenMapRelation relation;
    DisplayRect displayRect = {
        dataProvider.ConsumeIntegral<int32_t>(),
        dataProvider.ConsumeIntegral<int32_t>(),
        dataProvider.ConsumeIntegral<int32_t>(),
        dataProvider.ConsumeIntegral<int32_t>()
    };
    ScreenRect screenRect = {
        dataProvider.ConsumeIntegral<int32_t>(),
        dataProvider.ConsumeIntegral<int32_t>(),
        dataProvider.ConsumeIntegral<uint32_t>(),
        dataProvider.ConsumeIntegral<uint32_t>(),
    };
    relation.SetDisplayId(dataProvider.ConsumeIntegral<uint64_t>());
    relation.SetScreenId(dataProvider.ConsumeIntegral<uint64_t>());
    relation.SetDisplayRect(displayRect);
    relation.SetScreenRect(screenRect);
    (void)relation.GetDisplayId();
    (void)relation.GetScreenId();
    (void)relation.GetDisplayRect();
    (void)relation.GetScreenRect();

    nlohmann::json displayJson;
    nlohmann::json screenJson;
    nlohmann::json relationJson;
    to_json(displayJson, displayRect);
    to_json(screenJson, screenRect);
    to_json(relationJson, relation);
    from_json(jsonObj, displayRect);
    from_json(jsonObj, screenRect);
    from_json(jsonObj, relation);
    from_json(relationJson, relation);
}

void FuzzDataBuffer(FuzzedDataProvider &dataProvider)
{
    size_t capacity = dataProvider.ConsumeIntegralInRange<size_t>(0, MAX_BUFFER_SIZE);
    DataBuffer dataBuffer(capacity);
    dataBuffer.SetDataType(dataProvider.ConsumeIntegral<uint8_t>());
    dataBuffer.SetDataNumber(dataProvider.ConsumeIntegral<size_t>());
    dataBuffer.SetSize(dataProvider.ConsumeIntegralInRange<size_t>(0, dataBuffer.Capacity()));
    dataBuffer.ResetCapcity(dataProvider.ConsumeIntegralInRange<size_t>(0, MAX_BUFFER_SIZE));

    DirtyRect rect = {
        dataProvider.ConsumeIntegral<uint32_t>(),
        dataProvider.ConsumeIntegral<uint32_t>(),
        dataProvider.ConsumeIntegral<uint32_t>(),
        dataProvider.ConsumeIntegral<uint32_t>(),
        dataProvider.ConsumeIntegral<uint32_t>()
    };
    dataBuffer.AddDirtyRect(rect);
    (void)dataBuffer.Capacity();
    (void)dataBuffer.Data();
    (void)dataBuffer.DataType();
    (void)dataBuffer.DataNumber();
    (void)dataBuffer.GetDirtyRectVec();

    unsigned char *nullInput = nullptr;
    dataBuffer.AddData(dataProvider.ConsumeIntegralInRange<size_t>(0, GET_DATA_SIZE), nullInput);

    std::vector<uint8_t> output(GET_DATA_SIZE, 0);
    uint8_t *outputData = output.data();
    int32_t offset = dataProvider.ConsumeIntegralInRange<int32_t>(0, static_cast<int32_t>(MAX_BUFFER_SIZE));
    int32_t dataSize = dataProvider.ConsumeIntegralInRange<int32_t>(0, static_cast<int32_t>(GET_DATA_SIZE));
    if (dataBuffer.Data() != nullptr) {
        (void)dataBuffer.GetData(offset, dataSize, outputData);
    }
    outputData = nullptr;
    (void)dataBuffer.GetData(-static_cast<int32_t>(GET_DATA_SIZE), dataSize, outputData);
    (void)dataBuffer.GetData(0, dataSize, outputData);
}

void FuzzUtilStrings(FuzzedDataProvider &dataProvider)
{
    std::string value = dataProvider.ConsumeRandomLengthString(MAX_STRING_SIZE);
    std::string version = dataProvider.ConsumeRandomLengthString(MAX_STRING_SIZE);
    (void)GetAnonyString(value);
    (void)GetInterruptString(value);
    (void)IsSupportAVTransEngine(version);
    (void)GetCurrentTimeUs();
}
} // namespace

void CommonUtilsFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    nlohmann::json jsonObj = BuildMixedJson(dataProvider);
    FuzzJsonCheckers(jsonObj);
    FuzzVideoParam(dataProvider, jsonObj);
    FuzzMapRelation(dataProvider, jsonObj);
    FuzzDataBuffer(dataProvider);
    FuzzUtilStrings(dataProvider);
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::CommonUtilsFuzzTest(data, size);
    return 0;
}
