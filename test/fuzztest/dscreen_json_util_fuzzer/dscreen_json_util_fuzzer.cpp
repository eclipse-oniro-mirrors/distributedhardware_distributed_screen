/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "dscreen_json_util_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>

#include "dscreen_json_util.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "nlohmann/json.hpp"

namespace OHOS {
namespace DistributedHardware {
static void CallIsFunctions(const nlohmann::json &obj, const std::string &key)
{
    IsString(obj, key);
    IsInt32(obj, key);
    IsUInt32(obj, key);
    IsUInt8(obj, key);
    IsInt64(obj, key);
    IsUInt64(obj, key);
    IsFloat(obj, key);
    IsArray(obj, key);
    IsBool(obj, key);
}

static void BuildTypedJson(FuzzedDataProvider &dataProvider, nlohmann::json &obj)
{
    obj["strVal"] = dataProvider.ConsumeRandomLengthString();
    obj["intVal"] = dataProvider.ConsumeIntegral<int32_t>();
    obj["uintVal"] = dataProvider.ConsumeIntegral<uint32_t>();
    obj["floatVal"] = dataProvider.ConsumeFloatingPoint<double>();
    obj["arrVal"] = nlohmann::json::array({1, 2, 3});
    obj["boolVal"] = dataProvider.ConsumeBool();
}

static void TestTypedBranches(nlohmann::json &obj)
{
    // valid-type keys → true branch
    CallIsFunctions(obj, "strVal");
    CallIsFunctions(obj, "intVal");
    CallIsFunctions(obj, "uintVal");
    CallIsFunctions(obj, "floatVal");
    CallIsFunctions(obj, "arrVal");
    CallIsFunctions(obj, "boolVal");

    // missing key → false branch
    CallIsFunctions(obj, "nonexistent");
}

static void TestFuzzedJson(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    size_t remaining = fdp.remaining_bytes();
    if (remaining == 0) {
        return;
    }

    std::string rawJson(fdp.ConsumeRandomLengthString());
    nlohmann::json fuzzObj = nlohmann::json::parse(rawJson, nullptr, false);
    if (fuzzObj.is_discarded() || !fuzzObj.is_object()) {
        return;
    }

    for (auto it = fuzzObj.begin(); it != fuzzObj.end(); ++it) {
        CallIsFunctions(fuzzObj, it.key());
    }
}

void DscreenJsonUtilFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    nlohmann::json obj;
    BuildTypedJson(dataProvider, obj);
    TestTypedBranches(obj);
    TestFuzzedJson(data, size);
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::DscreenJsonUtilFuzzTest(data, size);
    return 0;
}
