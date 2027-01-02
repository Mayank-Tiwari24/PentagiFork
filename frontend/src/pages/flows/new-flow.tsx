import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { toast } from 'sonner';

import { AppHeader, AppHeaderContent, AppHeaderTitle } from '@/components/layouts/app/app-header';
import { Card, CardContent } from '@/components/ui/card';
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { FlowForm, type FlowFormValues } from '@/features/flows/flow-form';
import { buildFlowRoEPayload, saveFlowRoE } from '@/lib/flow-roe';
import { routes } from '@/lib/routes';
import { useFlows } from '@/providers/flows-provider';
import { useProviders } from '@/providers/providers-provider';
import { useSystemSettings } from '@/providers/system-settings-provider';

function NewFlow() {
    const navigate = useNavigate();

    const { selectedProvider } = useProviders();
    const { createFlow, createFlowWithAssistant } = useFlows();
    const { settings } = useSystemSettings();

    const [isLoading, setIsLoading] = useState(false);
    const [flowType, setFlowType] = useState<'assistant' | 'automation'>('automation');

    const shouldUseAgents = useMemo(() => {
        return settings?.assistantUseAgents ?? false;
    }, [settings?.assistantUseAgents]);

    const handleSubmit = async (values: FlowFormValues) => {
        if (isLoading) {
            return false;
        }

        setIsLoading(true);

        try {
            const hasScopeInclude = values.scopeInclude && values.scopeInclude.trim().length > 0;
            const hasScopeExclude = values.scopeExclude && values.scopeExclude.trim().length > 0;

            let finalMessage = values.message;

            if (hasScopeInclude || hasScopeExclude) {
                finalMessage += '\n\n[SCOPE OF WORK]';

                if (hasScopeInclude) {
                    finalMessage += `\nIncluded Targets:\n${values.scopeInclude?.trim()}`;
                }

                if (hasScopeExclude) {
                    finalMessage += `\n\nExcluded Targets (DO NOT TOUCH):\n${values.scopeExclude?.trim()}`;
                }
            }

            const finalValues = { ...values, message: finalMessage };

            const flowId =
                flowType === 'automation' ? await createFlow(finalValues) : await createFlowWithAssistant(finalValues);

            if (!flowId) {
                return false;
            }

            const roePayload = buildFlowRoEPayload(values);

            if (roePayload) {
                try {
                    await saveFlowRoE(String(flowId), roePayload);
                } catch {
                    toast.error(
                        'Flow created, but saving the Rules of Engagement failed. ' +
                            'Scope enforcement will fall back to server configuration.',
                    );
                }
            }

            navigate(routes.flow(flowId, { tab: flowType }));

            return true;
        } finally {
            setIsLoading(false);
        }
    };

    return (
        <>
            <AppHeader>
                <AppHeaderContent>
                    <AppHeaderTitle>New flow</AppHeaderTitle>
                </AppHeaderContent>
            </AppHeader>
            <div className="flex min-h-[calc(100dvh-3rem)] items-center justify-center p-4">
                <Card className="w-full max-w-2xl">
                    <CardContent className="flex flex-col gap-4 pt-6">
                        <div className="flex flex-col gap-2 text-center">
                            <h2 className="text-2xl font-semibold">Create a new flow</h2>
                            <p className="text-muted-foreground">Describe what you would like PentAGI to test</p>
                        </div>
                        <Tabs
                            onValueChange={(value) => setFlowType(value as 'assistant' | 'automation')}
                            value={flowType}
                        >
                            <TabsList className="grid w-full grid-cols-2">
                                <TabsTrigger
                                    disabled={isLoading}
                                    value="automation"
                                >
                                    Automation
                                </TabsTrigger>
                                <TabsTrigger
                                    disabled={isLoading}
                                    value="assistant"
                                >
                                    Assistant
                                </TabsTrigger>
                            </TabsList>
                        </Tabs>
                        <FlowForm
                            defaultValues={{
                                providerName: selectedProvider?.name ?? '',
                                useAgents: shouldUseAgents,
                            }}
                            isSubmitting={isLoading}
                            onSubmit={handleSubmit}
                            placeholder={
                                !isLoading
                                    ? flowType === 'automation'
                                        ? 'Describe what you would like PentAGI to test...'
                                        : 'What would you like me to help you with?'
                                    : 'Creating a new flow...'
                            }
                            type={flowType}
                        />
                    </CardContent>
                </Card>
            </div>
        </>
    );
}

export default NewFlow;
