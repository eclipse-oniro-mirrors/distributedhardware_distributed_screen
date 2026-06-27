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

#include "dscreen_hidumper_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "dscreen_constants.h"
#include "dscreen_hidumper.h"
#include "fuzzer/FuzzedDataProvider.h"

namespace OHOS {
namespace DistributedHardware {
void DscreenHidumperFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    std::string arg0(dataProvider.ConsumeRandomLengthString());

    // Test Dump with single arg (hits -h, --dump, --redump, --stopdump, or illegal)
    std::vector<std::string> args;
    args.push_back(arg0);
    std::string result;
    DscreenHidumper::GetInstance().Dump(args, result);

    // Test Dump with empty args (hits ShowHelp path)
    std::vector<std::string> emptyArgs;
    std::string emptyResult;
    DscreenHidumper::GetInstance().Dump(emptyArgs, emptyResult);

    // Test Dump with multiple args (hits ShowIllegalInfomation path)
    std::vector<std::string> multiArgs = {arg0, "extraArg"};
    std::string multiResult;
    DscreenHidumper::GetInstance().Dump(multiArgs, multiResult);

    // Test flag manipulation
    DscreenHidumper::GetInstance().GetFlagStatus();
    DscreenHidumper::GetInstance().SetFlagFalse();

    DscreenHidumper::GetInstance().GetFileFlag();
    DscreenHidumper::GetInstance().SetFileFlagTrue();
    DscreenHidumper::GetInstance().SetFileFlagFalse();

    DscreenHidumper::GetInstance().GetReDumpFlag();
    DscreenHidumper::GetInstance().SetReDumpFlagTrue();
    DscreenHidumper::GetInstance().SetReDumpFlagFalse();

    DscreenHidumper::GetInstance().GetTransReDumpFlag();
    DscreenHidumper::GetInstance().SetTransReDumpFlagTrue();
    DscreenHidumper::GetInstance().SetTransReDumpFlagFalse();
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::DscreenHidumperFuzzTest(data, size);
    return 0;
}
