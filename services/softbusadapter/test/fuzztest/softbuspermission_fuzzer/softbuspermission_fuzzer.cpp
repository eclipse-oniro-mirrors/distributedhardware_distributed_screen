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

#include "softbuspermission_fuzzer.h"

#include <string>
#include <vector>

#include "fuzzer/FuzzedDataProvider.h"
#include "nlohmann/json.hpp"
#include "softbus_permission_check.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
constexpr size_t MAX_STRING_SIZE = 512;
constexpr const char *ACCOUNT_ID = "accountId";

std::string BuildAccessInfo(FuzzedDataProvider &dataProvider)
{
    if (dataProvider.ConsumeBool()) {
        nlohmann::json jsonObj;
        if (dataProvider.ConsumeBool()) {
            jsonObj[ACCOUNT_ID] = dataProvider.ConsumeRandomLengthString(MAX_STRING_SIZE);
        } else {
            jsonObj[ACCOUNT_ID] = dataProvider.ConsumeIntegral<int64_t>();
        }
        return jsonObj.dump();
    }
    return dataProvider.ConsumeRandomLengthString(MAX_STRING_SIZE);
}
}

void SoftBusPermissionFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    AccountInfo callerAccountInfo;
    std::string networkId = dataProvider.ConsumeRandomLengthString(MAX_STRING_SIZE);
    (void)SoftBusPermissionCheck::TransCallerInfo(nullptr, callerAccountInfo, networkId);

    SocketAccessInfo callerInfo = {};
    (void)SoftBusPermissionCheck::TransCallerInfo(&callerInfo, callerAccountInfo, networkId);

    std::string accessInfo = BuildAccessInfo(dataProvider);
    std::vector<char> accessInfoData(accessInfo.begin(), accessInfo.end());
    accessInfoData.push_back('\0');
    callerInfo.userId = dataProvider.ConsumeIntegral<int32_t>();
    callerInfo.localTokenId = dataProvider.ConsumeIntegral<uint64_t>();
    callerInfo.extraAccessInfo = accessInfoData.data();
    (void)SoftBusPermissionCheck::TransCallerInfo(&callerInfo, callerAccountInfo, networkId);
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::SoftBusPermissionFuzzTest(data, size);
    return 0;
}
