/*
 * Copyright (c) 2021 Huawei Device Co., Ltd.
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

#include "screenclient_fuzzer.h"

#include <memory>

#include "axis_event.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "key_event.h"
#include "pointer_event.h"
#include "screen_client.h"
#include "screen_client_window_adapter.h"

namespace OHOS {
namespace DistributedHardware {
void ScreenClientFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    int32_t windowId = dataProvider.ConsumeIntegral<int32_t>();
    int32_t startX = dataProvider.ConsumeIntegral<int32_t>();
    int32_t startY = dataProvider.ConsumeIntegral<int32_t>();
    auto windowProperty = std::make_shared<WindowProperty>();
    windowProperty->type = dataProvider.ConsumeIntegral<int32_t>();
    windowProperty->displayId = dataProvider.ConsumeIntegral<uint64_t>();
    windowProperty->startX = startX;
    windowProperty->startY = startY;
    windowProperty->width = dataProvider.ConsumeIntegral<uint32_t>();
    windowProperty->height = dataProvider.ConsumeIntegral<uint32_t>();

    int32_t addWindowRet = ScreenClient::GetInstance().AddWindow(windowProperty);
    int32_t validWindowId = (addWindowRet > 0) ? addWindowRet : windowId;
    (void)ScreenClient::GetInstance().ShowWindow(validWindowId);
    (void)ScreenClient::GetInstance().HideWindow(validWindowId);
    (void)ScreenClient::GetInstance().MoveWindow(validWindowId, startX, startY);
    (void)ScreenClient::GetInstance().GetSurface(validWindowId);
    (void)ScreenClient::GetInstance().RemoveWindow(validWindowId);
    (void)ScreenClient::GetInstance().DestroyAllWindow();

    sptr<Surface> surface = ScreenClientWindowAdapter::GetInstance().CreateWindow(windowProperty, windowId);
    validWindowId = (surface != nullptr) ? windowId : validWindowId;
    (void)ScreenClientWindowAdapter::GetInstance().ShowWindow(validWindowId);
    (void)ScreenClientWindowAdapter::GetInstance().HideWindow(validWindowId);
    (void)ScreenClientWindowAdapter::GetInstance().MoveWindow(validWindowId, startX, startY);
    (void)ScreenClientWindowAdapter::GetInstance().RemoveWindow(validWindowId);
    (void)ScreenClientWindowAdapter::GetInstance().DestroyAllWindow();

    ScreenClientInputEventListener listener;
    std::shared_ptr<MMI::PointerEvent> pointerEvent = nullptr;
    std::shared_ptr<MMI::KeyEvent> keyEvent = nullptr;
    std::shared_ptr<MMI::AxisEvent> axisEvent = nullptr;
    (void)listener.OnInputEvent(pointerEvent);
    (void)listener.OnInputEvent(keyEvent);
    (void)listener.OnInputEvent(axisEvent);
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::ScreenClientFuzzTest(data, size);
    return 0;
}
